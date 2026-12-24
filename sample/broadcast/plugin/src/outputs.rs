//! OBS に見せる出力と、ツールメニューの「開始」「停止」。
//!
//! OBS から呼ばれる関数で panic すると OBS ごと落ちるので、`unwrap` を書かない。

use crate::obs::{self, EncoderPacket, Opaque, OutputInfo};
use crate::publishers::{self, Config, Failure, Link};
use std::ffi::{CStr, CString, c_char, c_int, c_void};
use std::path::PathBuf;
use std::ptr::{null, null_mut};
use std::sync::atomic::{AtomicI32, AtomicPtr, Ordering};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::time::Duration;
use tokio::runtime::Runtime;
use tokio::task::JoinHandle;

const ID: &CStr = c"apus_webtransport_output";
const NAME: &CStr = c"apus WebTransport";

/// 終わりの挨拶を送り切るのを、停止のときに待つ時間。
const SHUTDOWN_DEADLINE: Duration = Duration::from_secs(2);

static MODULE: AtomicPtr<Opaque> = AtomicPtr::new(null_mut());

/// 動かしている配信。1 つだけ。
static CURRENT: Mutex<Option<Broadcast>> = Mutex::new(None);

/// libobs の出力か符号化器。
#[derive(Clone, Copy)]
struct ObsHandle(*mut Opaque);

// SAFETY: libobs の出力と符号化器は内側で錠を持ち、どのスレッドから呼んでもよい。
unsafe impl Send for ObsHandle {}
// SAFETY: 同上。
unsafe impl Sync for ObsHandle {}

/// 錠の順序: `control` を握ったまま libobs を呼んでよい。`link` は握ったまま
/// 呼ばない。符号化スレッドが libobs の錠の内側で `link` を取るため。
struct Shared {
    handle: ObsHandle,
    control: Mutex<Control>,
    link: Mutex<Option<Link>>,
    dropped: AtomicI32,
}

#[derive(Default)]
struct Control {
    /// 開始と停止のたびに進む。古い試みは、自分の番号でなければ何もしない。
    attempt: u64,
    task: Option<JoinHandle<()>>,
}

struct Output {
    shared: Arc<Shared>,
    /// 落とすと、タスクが止まるまで待つ。以後 `handle` は誰も触らない。
    runtime: Runtime,
}

fn lock<T>(mutex: &Mutex<T>) -> MutexGuard<'_, T> {
    mutex.lock().unwrap_or_else(PoisonError::into_inner)
}

fn log(level: c_int, message: &str) {
    let message = CString::new(message.replace('\0', " ")).unwrap_or_default();
    // SAFETY: 書式は固定で、引数は NUL 終端の文字列 1 つ。
    unsafe { obs::blog(level, c"[apus-broadcast] %s".as_ptr(), message.as_ptr()) }
}

fn read_config() -> Result<Config, Failure> {
    // SAFETY: `MODULE` は読み込み時に libobs が渡したもの。戻り値は `bfree` で返す。
    let path = unsafe {
        let module = MODULE.load(Ordering::Acquire);
        let raw = obs::obs_module_get_config_path(module, c"config.json".as_ptr());
        if raw.is_null() {
            return Err("OBS has no config directory for this plugin".into());
        }
        let path = PathBuf::from(CStr::from_ptr(raw).to_string_lossy().into_owned());
        obs::bfree(raw.cast());
        path
    };
    publishers::read_json(&path)
}

// ---- 出力 ---------------------------------------------------------------

unsafe extern "C" fn get_name(_: *mut c_void) -> *const c_char {
    NAME.as_ptr()
}

unsafe extern "C" fn create(_: *mut Opaque, output: *mut Opaque) -> *mut c_void {
    let runtime = tokio::runtime::Builder::new_multi_thread().worker_threads(2).enable_all().build();
    let runtime = match runtime {
        Ok(runtime) => runtime,
        Err(error) => {
            log(obs::LOG_WARNING, &format!("cannot start the runtime: {error}"));
            return null_mut();
        }
    };
    let shared = Arc::new(Shared {
        handle: ObsHandle(output),
        control: Mutex::default(),
        link: Mutex::new(None),
        dropped: AtomicI32::new(0),
    });
    Box::into_raw(Box::new(Output { shared, runtime })).cast()
}

unsafe extern "C" fn destroy(data: *mut c_void) {
    // SAFETY: `create` が渡したもの。libobs は以後使わない。
    let output = unsafe { Box::from_raw(data.cast::<Output>()) };
    *lock(&output.shared.link) = None;
    let task = lock(&output.shared.control).task.take();
    if let Some(task) = task {
        let wait = async { tokio::time::timeout(SHUTDOWN_DEADLINE, task).await };
        let _ = output.runtime.block_on(wait);
    }
}

unsafe extern "C" fn start(data: *mut c_void) -> bool {
    // SAFETY: `create` が渡したもので、`destroy` まで生きている。
    let output = unsafe { &*data.cast::<Output>() };
    // 繋ぎ直しのたびに読み直す。中継を立て直すと証明書と鍵が変わるため。
    let config = match read_config() {
        Ok(config) => config,
        Err(error) => {
            log(obs::LOG_WARNING, &error.to_string());
            return false;
        }
    };
    let handle = output.shared.handle.0;
    // SAFETY: `handle` は生きている。
    let ready = unsafe {
        obs::obs_output_can_begin_data_capture(handle, 0)
            && obs::obs_output_initialize_encoders(handle, 0)
    };
    if !ready {
        log(obs::LOG_WARNING, "cannot initialize the encoders");
        return false;
    }
    // libobs は配信ごとの数として読む。
    output.shared.dropped.store(0, Ordering::Relaxed);
    let mut control = lock(&output.shared.control);
    control.attempt += 1;
    let shared = Arc::clone(&output.shared);
    control.task = Some(output.runtime.spawn(publish(shared, control.attempt, config.connection)));
    true
}

async fn publish(shared: Arc<Shared>, attempt: u64, connection: PathBuf) {
    let (link, pump) = match publishers::connect(&connection).await {
        Ok(connected) => connected,
        Err(error) => {
            log(obs::LOG_WARNING, &format!("cannot connect: {error}"));
            stop_with(&shared, attempt, obs::STOP_CONNECT_FAILED);
            return;
        }
    };
    if !begin(&shared, attempt, link) {
        return;
    }
    log(obs::LOG_INFO, "live");
    match pump.run().await {
        Ok(()) => log(obs::LOG_INFO, "stopped"),
        Err(error) => {
            log(obs::LOG_WARNING, &format!("disconnected: {error}"));
            stop_with(&shared, attempt, obs::STOP_DISCONNECTED);
        }
    }
}

fn begin(shared: &Shared, attempt: u64, link: Link) -> bool {
    let control = lock(&shared.control);
    // 繋いでいる間に停止を押されていたら、始めない。
    if control.attempt != attempt {
        return false;
    }
    *lock(&shared.link) = Some(link);
    // SAFETY: `handle` は `destroy` がこのタスクを待つので生きている。
    unsafe { obs::obs_output_begin_data_capture(shared.handle.0, 0) }
}

/// 失敗を libobs に伝える。繋ぎ直しは libobs が決める。
fn stop_with(shared: &Shared, attempt: u64, code: c_int) {
    let control = lock(&shared.control);
    if control.attempt == attempt {
        *lock(&shared.link) = None;
        // SAFETY: `begin` と同じ。
        unsafe { obs::obs_output_signal_stop(shared.handle.0, code) }
    }
}

unsafe extern "C" fn stop(data: *mut c_void, _: u64) {
    // SAFETY: `start` と同じ。
    let output = unsafe { &*data.cast::<Output>() };
    let mut control = lock(&output.shared.control);
    control.attempt += 1;
    // 送り待ちを出し切ってから、タスクが自分でセッションを閉じる。
    *lock(&output.shared.link) = None;
    // SAFETY: `handle` は生きている。
    unsafe { obs::obs_output_end_data_capture(output.shared.handle.0) }
}

unsafe extern "C" fn encoded_packet(data: *mut c_void, packet: *const EncoderPacket) {
    // SAFETY: `start` と同じ。
    let output = unsafe { &*data.cast::<Output>() };
    let shared = &output.shared;
    // SAFETY: null か、この呼び出しの間だけ有効なパケット。null は符号化の失敗。
    let Some(packet) = (unsafe { packet.as_ref() }) else {
        *lock(&shared.link) = None;
        // SAFETY: `handle` は生きている。`link` の錠は手放してある。
        unsafe { obs::obs_output_signal_stop(shared.handle.0, obs::STOP_ENCODE_ERROR) }
        return;
    };
    // SAFETY: libobs が長さと対で渡している。
    let payload = unsafe { borrow_bytes(packet.data, packet.size) };
    // SPS と PPS はパケットの外にある。キーフレームごとに付ければ、どの区切りも
    // 単独で復号できる。
    let is_key_video = packet.kind == obs::ENCODER_VIDEO && packet.keyframe;
    // SAFETY: `encoder` はこの呼び出しの間生きている。
    let header = if is_key_video { unsafe { borrow_extra_data(packet.encoder) } } else { &[] };
    let timestamp = to_micros(packet);

    let mut link = lock(&shared.link);
    let Some(link) = link.as_mut() else { return };
    if packet.kind != obs::ENCODER_VIDEO {
        link.push_audio(timestamp, payload);
    } else if !link.push_video(packet.keyframe, timestamp, [header, payload]) {
        shared.dropped.fetch_add(1, Ordering::Relaxed);
    }
}

/// B フレームを切ってあるので、表示時刻は送る順に並ぶ。
fn to_micros(packet: &EncoderPacket) -> u64 {
    let micros = i128::from(packet.pts) * 1_000_000 * i128::from(packet.timebase_num)
        / i128::from(packet.timebase_den.max(1));
    u64::try_from(micros).unwrap_or(0)
}

/// # Safety
///
/// `data` は null か、`'a` の間 `size` バイト読めること。
unsafe fn borrow_bytes<'a>(data: *const u8, size: usize) -> &'a [u8] {
    if data.is_null() || size == 0 {
        return &[];
    }
    // SAFETY: 呼び出し側の約束。
    unsafe { std::slice::from_raw_parts(data, size) }
}

/// # Safety
///
/// `encoder` が `'a` の間生きていること。
unsafe fn borrow_extra_data<'a>(encoder: *const Opaque) -> &'a [u8] {
    let (mut data, mut size) = (null_mut(), 0);
    // SAFETY: 書き先は有効。返るのは符号化器が持つ領域。
    unsafe {
        if obs::obs_encoder_get_extra_data(encoder, &mut data, &mut size) {
            return borrow_bytes(data, size);
        }
    }
    &[]
}

unsafe extern "C" fn get_dropped_frames(data: *mut c_void) -> c_int {
    // SAFETY: `start` と同じ。
    let output = unsafe { &*data.cast::<Output>() };
    output.shared.dropped.load(Ordering::Relaxed)
}

// ---- メニュー -----------------------------------------------------------

/// 出力と、それが使う符号化器。落とせば配信を止めて全部返す。
///
/// 符号化器の参照は、出力より長く自分で持つ。出力が参照を取るのは新しい OBS だけで、
/// 30.0 は取らない。付けてすぐ手放すと、符号化器のない出力が残る。
struct Broadcast {
    output: ObsHandle,
    encoders: [ObsHandle; 2],
}

impl Drop for Broadcast {
    fn drop(&mut self) {
        // SAFETY: どれも自分の参照を 1 つずつ返す。以後触らない。
        unsafe {
            if !self.output.0.is_null() {
                obs::obs_output_stop(self.output.0);
                obs::obs_output_release(self.output.0);
            }
            for encoder in self.encoders {
                obs::obs_encoder_release(encoder.0);
            }
        }
    }
}

/// 符号化器を付けた出力を組み立てる。
fn build_broadcast(config: &Config) -> Result<Broadcast, Failure> {
    let encoder_id = CString::new(config.video_encoder.as_str())?;
    // SAFETY: 渡す文字列はどれも NUL 終端で、libobs が複製する。`settings` は
    // その場で手放し、残りは `Broadcast` が持つ。
    unsafe {
        let settings = obs::obs_data_create();
        obs::obs_data_set_string(settings, c"rate_control".as_ptr(), c"CBR".as_ptr());
        obs::obs_data_set_int(settings, c"bitrate".as_ptr(), config.video_bitrate.into());
        // 遅れて飛ばす視聴者が待つのは、次のキーフレームまで。
        obs::obs_data_set_int(settings, c"keyint_sec".as_ptr(), 1);
        obs::obs_data_set_int(settings, c"bf".as_ptr(), 0);
        if encoder_id.as_c_str() == c"obs_x264" {
            obs::obs_data_set_string(settings, c"tune".as_ptr(), c"zerolatency".as_ptr());
        }
        let name = c"apus video".as_ptr();
        let video = obs::obs_video_encoder_create(encoder_id.as_ptr(), name, settings, null_mut());
        obs::obs_data_release(settings);
        if video.is_null() {
            return Err(format!("cannot create the video encoder {}", config.video_encoder).into());
        }
        obs::obs_encoder_set_video(video, obs::obs_get_video());

        let settings = obs::obs_data_create();
        obs::obs_data_set_int(settings, c"bitrate".as_ptr(), config.audio_bitrate.into());
        let (id, name) = (c"ffmpeg_opus".as_ptr(), c"apus audio".as_ptr());
        let audio = obs::obs_audio_encoder_create(id, name, settings, 0, null_mut());
        obs::obs_data_release(settings);
        if audio.is_null() {
            obs::obs_encoder_release(video);
            return Err("cannot create the Opus encoder".into());
        }
        obs::obs_encoder_set_audio(audio, obs::obs_get_audio());

        let output = obs::obs_output_create(ID.as_ptr(), NAME.as_ptr(), null_mut(), null_mut());
        let broadcast = Broadcast {
            output: ObsHandle(output),
            encoders: [ObsHandle(video), ObsHandle(audio)],
        };
        if output.is_null() {
            return Err("cannot create the output".into());
        }
        obs::obs_output_set_video_encoder(output, video);
        obs::obs_output_set_audio_encoder(output, audio, 0);
        Ok(broadcast)
    }
}

unsafe extern "C" fn start_broadcast(_: *mut c_void) {
    let mut current = lock(&CURRENT);
    if let Some(broadcast) = current.as_ref() {
        let output = broadcast.output.0;
        // SAFETY: `CURRENT` にある間は生きている。
        if unsafe { obs::obs_output_active(output) || obs::obs_output_reconnecting(output) } {
            log(obs::LOG_INFO, "already broadcasting");
            return;
        }
    }
    // 前の出力は使い回さない。設定の変更と、OBS の映像設定のやり直しを拾うため。
    *current = None;
    match read_config().and_then(|config| build_broadcast(&config)) {
        // SAFETY: いま作ったもの。
        Ok(broadcast) if unsafe { obs::obs_output_start(broadcast.output.0) } => {
            *current = Some(broadcast);
        }
        Ok(_) => log(obs::LOG_WARNING, "cannot start"),
        Err(error) => log(obs::LOG_WARNING, &error.to_string()),
    }
}

unsafe extern "C" fn stop_broadcast(_: *mut c_void) {
    *lock(&CURRENT) = None;
}

unsafe extern "C" fn handle_event(event: c_int, _: *mut c_void) {
    match event {
        // SAFETY: 引数は使わない。
        obs::EVENT_EXIT => unsafe { stop_broadcast(null_mut()) },
        // `e2e/` が使う。メニューを押せない所で始めるため。
        obs::EVENT_FINISHED_LOADING if std::env::var_os("APUS_BROADCAST_AUTOSTART").is_some() => {
            // SAFETY: 引数は使わない。
            unsafe { start_broadcast(null_mut()) }
        }
        _ => {}
    }
}

// ---- モジュール ---------------------------------------------------------

#[unsafe(no_mangle)]
pub extern "C" fn obs_module_set_pointer(module: *mut Opaque) {
    MODULE.store(module, Ordering::Release);
}

#[unsafe(no_mangle)]
pub extern "C" fn obs_module_ver() -> u32 {
    obs::API_VERSION
}

#[unsafe(no_mangle)]
pub extern "C" fn obs_module_load() -> bool {
    let info = OutputInfo {
        id: ID.as_ptr(),
        flags: obs::OUTPUT_AV | obs::OUTPUT_ENCODED,
        get_name,
        create,
        destroy,
        start,
        stop,
        raw_video: None,
        raw_audio: None,
        encoded_packet,
        update: None,
        get_defaults: None,
        get_properties: None,
        unused1: None,
        get_total_bytes: None,
        get_dropped_frames,
        type_data: null_mut(),
        free_type_data: None,
        get_congestion: None,
        get_connect_time_ms: None,
        encoded_video_codecs: c"h264".as_ptr(),
        encoded_audio_codecs: c"opus".as_ptr(),
        raw_audio2: None,
        protocols: null(),
    };
    // SAFETY: libobs は `info` を複製する。中の文字列は `'static`。
    unsafe { obs::obs_register_output_s(&info, size_of::<OutputInfo>()) };
    true
}

/// 画面の部品は、全部のモジュールが読み込まれた後に足す。
#[unsafe(no_mangle)]
pub extern "C" fn obs_module_post_load() {
    // SAFETY: 文字列は `'static`。呼び返される関数はモジュールと同じだけ生きる。
    unsafe {
        obs::obs_frontend_add_tools_menu_item(
            c"apus WebTransport: 配信を開始".as_ptr(),
            start_broadcast,
            null_mut(),
        );
        obs::obs_frontend_add_tools_menu_item(
            c"apus WebTransport: 配信を停止".as_ptr(),
            stop_broadcast,
            null_mut(),
        );
        obs::obs_frontend_add_event_callback(handle_event, null_mut());
    }
}

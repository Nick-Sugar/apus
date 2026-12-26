//! libobs と obs-frontend-api のうち使うものだけの宣言。
//!
//! 構造体 2 つは OBS 30.0.2 と 32.0.2 のヘッダを見比べ、同じ形だと確かめてある。
//! Windows では `raw-dylib` で繋ぐので、OBS の開発用ファイルは要らない。Linux の
//! `.so` は未解決のまま残し、読み込んだ OBS 自身の記号に解決させる。

use std::ffi::{c_char, c_int, c_longlong, c_void};

/// 中身を触らない型はまとめてこれで表す。
pub type Opaque = c_void;

/// `MAKE_SEMANTIC_VERSION(30, 0, 0)`。これより古い OBS は読み込みを断る。
pub const API_VERSION: u32 = 30 << 24;

pub const OUTPUT_AV: u32 = 0b11;
pub const OUTPUT_ENCODED: u32 = 0b100;

pub const STOP_CONNECT_FAILED: c_int = -2;
pub const STOP_DISCONNECTED: c_int = -5;
pub const STOP_ENCODE_ERROR: c_int = -8;

pub const ENCODER_VIDEO: c_int = 1;

pub const EVENT_EXIT: c_int = 17;
pub const EVENT_FINISHED_LOADING: c_int = 26;

pub const LOG_WARNING: c_int = 200;
pub const LOG_INFO: c_int = 300;

/// `struct encoder_packet`。受け取るだけ。
#[repr(C)]
pub struct EncoderPacket {
    pub data: *const u8,
    pub size: usize,
    pub pts: i64,
    pub dts: i64,
    pub timebase_num: i32,
    pub timebase_den: i32,
    pub kind: c_int,
    pub keyframe: bool,
    pub dts_usec: i64,
    pub sys_dts_usec: i64,
    pub priority: c_int,
    pub drop_priority: c_int,
    pub track_idx: usize,
    pub encoder: *mut Opaque,
}

/// 使わない欄。必ず null。
type Unused = Option<unsafe extern "C" fn()>;

/// `struct obs_output_info`。
#[repr(C)]
pub struct OutputInfo {
    pub id: *const c_char,
    pub flags: u32,
    pub get_name: unsafe extern "C" fn(*mut c_void) -> *const c_char,
    pub create: unsafe extern "C" fn(*mut Opaque, *mut Opaque) -> *mut c_void,
    pub destroy: unsafe extern "C" fn(*mut c_void),
    pub start: unsafe extern "C" fn(*mut c_void) -> bool,
    pub stop: unsafe extern "C" fn(*mut c_void, u64),
    pub raw_video: Unused,
    pub raw_audio: Unused,
    pub encoded_packet: unsafe extern "C" fn(*mut c_void, *const EncoderPacket),
    pub update: Unused,
    pub get_defaults: Unused,
    pub get_properties: Unused,
    pub unused1: Unused,
    pub get_total_bytes: Unused,
    pub get_dropped_frames: unsafe extern "C" fn(*mut c_void) -> c_int,
    pub type_data: *mut c_void,
    pub free_type_data: Unused,
    pub get_congestion: Unused,
    pub get_connect_time_ms: Unused,
    pub encoded_video_codecs: *const c_char,
    pub encoded_audio_codecs: *const c_char,
    pub raw_audio2: Unused,
    pub protocols: *const c_char,
}

#[cfg_attr(windows, link(name = "obs", kind = "raw-dylib"))]
unsafe extern "C" {
    pub fn blog(level: c_int, format: *const c_char, ...);
    pub fn bfree(pointer: *mut c_void);
    pub fn obs_module_get_config_path(module: *mut Opaque, file: *const c_char) -> *mut c_char;

    pub fn obs_data_create() -> *mut Opaque;
    pub fn obs_data_release(data: *mut Opaque);
    pub fn obs_data_set_int(data: *mut Opaque, name: *const c_char, value: c_longlong);
    pub fn obs_data_set_string(data: *mut Opaque, name: *const c_char, value: *const c_char);

    pub fn obs_get_video() -> *mut Opaque;
    pub fn obs_get_audio() -> *mut Opaque;

    pub fn obs_video_encoder_create(
        id: *const c_char,
        name: *const c_char,
        settings: *mut Opaque,
        hotkeys: *mut Opaque,
    ) -> *mut Opaque;
    pub fn obs_audio_encoder_create(
        id: *const c_char,
        name: *const c_char,
        settings: *mut Opaque,
        mixer: usize,
        hotkeys: *mut Opaque,
    ) -> *mut Opaque;
    pub fn obs_encoder_set_video(encoder: *mut Opaque, video: *mut Opaque);
    pub fn obs_encoder_set_audio(encoder: *mut Opaque, audio: *mut Opaque);
    pub fn obs_encoder_get_extra_data(
        encoder: *const Opaque,
        data: *mut *mut u8,
        size: *mut usize,
    ) -> bool;
    pub fn obs_encoder_release(encoder: *mut Opaque);

    pub fn obs_register_output_s(info: *const OutputInfo, size: usize);
    pub fn obs_output_create(
        id: *const c_char,
        name: *const c_char,
        settings: *mut Opaque,
        hotkeys: *mut Opaque,
    ) -> *mut Opaque;
    pub fn obs_output_release(output: *mut Opaque);
    pub fn obs_output_set_video_encoder(output: *mut Opaque, encoder: *mut Opaque);
    pub fn obs_output_set_audio_encoder(output: *mut Opaque, encoder: *mut Opaque, index: usize);
    pub fn obs_output_start(output: *mut Opaque) -> bool;
    pub fn obs_output_stop(output: *mut Opaque);
    pub fn obs_output_active(output: *const Opaque) -> bool;
    pub fn obs_output_reconnecting(output: *const Opaque) -> bool;
    pub fn obs_output_can_begin_data_capture(output: *const Opaque, flags: u32) -> bool;
    pub fn obs_output_initialize_encoders(output: *mut Opaque, flags: u32) -> bool;
    pub fn obs_output_begin_data_capture(output: *mut Opaque, flags: u32) -> bool;
    pub fn obs_output_end_data_capture(output: *mut Opaque);
    pub fn obs_output_signal_stop(output: *mut Opaque, code: c_int);
}

#[cfg_attr(windows, link(name = "obs-frontend-api", kind = "raw-dylib"))]
unsafe extern "C" {
    pub fn obs_frontend_add_tools_menu_item(
        name: *const c_char,
        callback: unsafe extern "C" fn(*mut c_void),
        data: *mut c_void,
    );
    pub fn obs_frontend_add_event_callback(
        callback: unsafe extern "C" fn(c_int, *mut c_void),
        data: *mut c_void,
    );
}

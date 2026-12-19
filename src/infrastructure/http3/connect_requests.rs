//! 拡張 CONNECT (RFC 9220) の送受信。
//!
//! WebTransport のセッションは、クライアントが開いた双方向ストリーム上の
//! `:method = CONNECT` / `:protocol = webtransport` から始まる
//! (draft-ietf-webtrans-http3-16 §3.2)。そのストリーム ID がそのままセッション ID になり、
//! ストリームはセッションが終わるまで開いたままになる。

use crate::domain::errors::{Error, Http3ErrorCode, Result};
use crate::infrastructure::codecs::buffers::Writer;
use crate::infrastructure::codecs::http3_frames::{Http3Frame, encode_http3_frame, frame_types};
use crate::infrastructure::codecs::qpack::{
    FieldIterator, FieldLine, accepts_field_name, encode_indexed_field, encode_named_field,
    encode_literal_field, encode_section_prefix, find_status, static_indexes,
};
use crate::infrastructure::codecs::structured_fields::{
    parse_string_item, parse_string_list, serialize_string_item,
};
use crate::infrastructure::http3::dispatchers::inspect_request_frame;
use crate::infrastructure::http3::readers::{read_frame_body_within, read_var_int};
use crate::infrastructure::http3::writers::write_all_within_deadline;

/// 応答を組み立てる作業バッファの大きさ。
const RESPONSE_BUFFER_LEN: usize = 128;

/// 拡張 CONNECT の応答を待つ上限。
const RESPONSE_DEADLINE: core::time::Duration = core::time::Duration::from_secs(10);

/// 拡張 CONNECT のヘッダブロックとして受け入れる最大長。
///
/// 実際に来るのは数百バイト。フレーム共通の上限 (1 MiB) を許す理由がない。
/// この値は `MAX_FIELD_SECTION_SIZE` として SETTINGS でも通知するので、
/// 行儀のよい相手には送る前に伝わる。
pub const MAX_CONNECT_BLOCK_LEN: usize = 16 * 1024;

/// 要求ヘッダで提示するアプリケーションプロトコルの一覧
/// (draft-ietf-webtrans-http3-16 §3.3)。Structured Field の List。
pub const AVAILABLE_PROTOCOLS_FIELD: &str = "wt-available-protocols";

/// 応答ヘッダで選んだアプリケーションプロトコル (同 §3.3)。Structured Field の Item。
pub const SELECTED_PROTOCOL_FIELD: &str = "wt-protocol";

/// 拡張 CONNECT への最終応答から読み取ったもの。
#[derive(Clone, PartialEq, Eq, Debug)]
pub struct ConnectResponse {
    /// `:status`。
    pub status: u16,
    /// `wt-protocol` の値。無いか、Structured Field の String として読めなければ
    /// [`None`] (draft-ietf-webtrans-http3-16 §3.3 はフィールドごと無視させる)。
    /// 提示した一覧に入っているかはここでは見ない。
    pub protocol: Option<String>,
}

/// 組み終えた拡張 CONNECT (`encode_connect_frame` の出力) を送り、最終応答を返す。
///
/// 組むのは呼び出し側。ストリームを開く前に組んでおけば、書けない要求 (形の不正、
/// 上限超え) でストリームを 1 本無駄にせずに済む。
///
/// 応答が 2xx ならセッションが確立する。判定そのものはドメイン側
/// ([`crate::domain::entities::sessions::Session::record_connect_response`]) が行う。
pub async fn send_connect_request(
    send: &mut quinn::SendStream,
    receive: &mut quinn::RecvStream,
    frame: &[u8],
) -> Result<ConnectResponse> {
    // 送るほうにも期限が要る。窓を開けないサーバは、応答しないサーバと同じだけ
    // こちらを待たせられる。
    write_all_within_deadline(send, frame).await?;

    // 期限を置く。CONNECT を受け取って応答しないサーバに、`open_session` を
    // 永久に握らせない。生存確認を入れているのでアイドルタイムアウトでは解けない。
    tokio::time::timeout(RESPONSE_DEADLINE, read_response(receive))
        .await
        .map_err(|_| Error::Http3(Http3ErrorCode::RequestIncomplete))?
}

/// 応答の HEADERS フレームを読み、最終応答の `:status` と `wt-protocol` を取り出す。
///
/// 最終応答の前に来てよいものは 2 つあり、どちらも読み飛ばす。
///
/// - **知らない型のフレーム。** RFC 9114 §9 は無視することを求める。GREASE を
///   送るサーバで落ちないよう、確保せずに捨てる ([`skip_to_headers`])。要求
///   ストリームに載ってはならない型 (HEADERS より前の DATA など) は従来どおり
///   `H3_FRAME_UNEXPECTED`。
/// - **1xx の中間応答。** 同 §4.1 は最終応答の前に 1 つ以上の中間応答を許す。
///   103 を最終応答と取り違えると、確立できたセッションを「断られた」と読む。
///
/// **上限は要求側と同じ [`MAX_CONNECT_BLOCK_LEN`] に絞る。** `MAX_FIELD_SECTION_SIZE`
/// として通知しているのはこの値で、同じ設定は要求にも応答にも掛かる。フレーム共通の
/// 1 MiB を応答側だけに許すと、通知した数字が片方でしか効かず、応答するだけの
/// サーバに確保量を決めさせることになる。中間応答はいくつ来ても 1 つずつ捨てるので
/// 確保は 1 ブロックぶんで頭打ちになり、時間は呼び出し側の `RESPONSE_DEADLINE` が切る。
async fn read_response(receive: &mut quinn::RecvStream) -> Result<ConnectResponse> {
    loop {
        let frame_type = read_var_int(receive).await?;
        skip_to_headers(receive, frame_type).await?;
        let block = read_frame_body_within(receive, MAX_CONNECT_BLOCK_LEN).await?;
        let status = find_status(&block)?;
        if !(100..200).contains(&status) {
            return Ok(ConnectResponse { status, protocol: find_selected_protocol(&block)? });
        }
    }
}

/// 応答ヘッダから `wt-protocol` を読む (draft-ietf-webtrans-http3-16 §3.3)。
///
/// 値は String の Item でなければならず、そうでなければフィールドごと無視する。
/// **2 行に分かれて来たものも無視する。** RFC 9651 §4.2 は行を `,` で繋いでから
/// 解くよう求めるので、繋いだ時点で Item ではなくなる。値の中身 (制御文字、前後の
/// 空白) は復号器が [`accepts_field_value`] で既に見ている。
///
/// [`accepts_field_value`]: crate::infrastructure::codecs::qpack::accepts_field_value
fn find_selected_protocol(block: &[u8]) -> Result<Option<String>> {
    let mut found = None;
    for line in FieldIterator::new(block)? {
        let line = line?;
        if line.name.as_ref() != SELECTED_PROTOCOL_FIELD.as_bytes() {
            continue;
        }
        if found.is_some() {
            return Ok(None);
        }
        found = Some(parse_string_item(line.value.as_ref()));
    }
    Ok(found.flatten())
}

/// 要求ストリームを HEADERS に行き当たるまで読み進める。
///
/// `frame_type` は読み終えた最初のフレーム型。戻ったときストリームは HEADERS の
/// 長さの直前にある。サーバ側の振り分け (要求の HEADERS より前) とクライアント側の
/// 応答の読み取り (最終応答の HEADERS より前) が同じ判定を使う。2 つ書くと必ずずれる。
///
/// - 要求ストリームに載ってはならない型は `H3_FRAME_UNEXPECTED` で返す。判定は
///   振り分け役の [`inspect_request_frame`] と共有する。
/// - それ以外の知らない型 (GREASE を含む) は読み捨てる。RFC 9114 §9:
///   "Implementations MUST ignore unknown or unsupported values in all
///   extensible protocol elements" — 中身は解かないので確保せず、長さに上限も
///   置かない。待たされる時間は呼び出し側の期限が切る。
pub(crate) async fn skip_to_headers(
    receive: &mut quinn::RecvStream,
    mut frame_type: u64,
) -> Result<()> {
    loop {
        inspect_request_frame(frame_type)?;
        if frame_type == frame_types::HEADERS {
            return Ok(());
        }
        let length = read_var_int(receive).await?;
        discard_bytes(receive, length).await?;
        frame_type = read_var_int(receive).await?;
    }
}

/// `length` バイトを確保せずに読み捨てる。
async fn discard_bytes(receive: &mut quinn::RecvStream, length: u64) -> Result<()> {
    let mut scratch = [0u8; 1024];
    let mut left = length;
    while left > 0 {
        let take = usize::try_from(left).map_or(scratch.len(), |left| left.min(scratch.len()));
        receive.read_exact(&mut scratch[..take]).await?;
        left -= take as u64;
    }
    Ok(())
}

/// 受け取った拡張 CONNECT の疑似ヘッダ。
///
/// 値を所有するのは、読み取りバッファの寿命がここで切れるため。1 セッションにつき
/// 1 度しか作らないので、確保の回数は問題にならない。
///
/// # ここにあるのは相手が決めた値
///
/// 制御文字は読み取り時に弾いてあるが、それ以上の検証はしていない。長さも中身も
/// 相手の自由なので、経路や仮想ホストの判定に使う前に応用側で確かめること。
#[derive(Clone, PartialEq, Eq, Debug, Default)]
pub struct ConnectRequest {
    /// `:method`。
    pub method: String,
    /// `:protocol`。拡張 CONNECT でなければ [`None`]。
    pub protocol: Option<String>,
    /// `:authority`。
    ///
    /// 読み取りの時点で**権限要素の形をしていること**だけは確かめてある —
    /// userinfo (`@`) を含まず、権限を終わらせる `/`・`?`・`#` も空白も無い
    /// (RFC 9114 §4.3.1、RFC 3986 §3.2)。
    ///
    /// **それ以上の意味は無い。本クレートは照合しない。** SNI とも証明書とも
    /// 突き合わせていないので、ここに入るのは「相手がそう名乗った」以上のもので
    /// はない。仮想ホストで振り分けるなら、自分が持つ名前の一覧と**完全一致で**
    /// 突き合わせ、合わなければ 421 で断ること。突き合わせないと、1 つの証明書で
    /// 受けている別のホスト向けの経路へ入り込める。
    pub authority: String,
    /// `:path`。
    ///
    /// 読み取りの時点で `/` から始まることだけは確かめてある (RFC 9110 §4.2.1)。
    /// **それ以上の意味は無い。** 長さも中身も相手の自由で、`%2e%2e` や `?` 以降を
    /// 解いてはいないので、経路として使う前に正規化と照合を済ませること。
    pub path: String,
    /// `origin`。ブラウザ以外のクライアントは付けないことがある。
    ///
    /// # 照合しないなら、任意のページから繋がれる
    ///
    /// WebTransport にプリフライトは無く、同一オリジンポリシーも掛からない。
    /// ブラウザは利用者の資格情報を載せたまま、どのページからでもこのサーバへ
    /// 接続できる。サーバが `origin` を照合しないかぎり、悪意あるページが利用者の
    /// ブラウザを踏み台にできる (CSRF と同じ形)。
    ///
    /// ブラウザからの接続を受けるサーバは、**許すオリジンの一覧と突き合わせ、
    /// 合わなければ拒否すること。** [`None`] を通してよいのは、ブラウザ以外の
    /// クライアントだけを相手にする場合に限る。ライブラリ側で決め打ちにはしない。
    /// 突き合わせは [`ConnectRequest::matches_origin`] で済む。
    pub origin: Option<String>,
    /// `wt-available-protocols` に並んだアプリケーションプロトコル
    /// (draft-ietf-webtrans-http3-16 §3.3)。並びはクライアントの優先順。
    ///
    /// 空なのは 3 通り — 付いていない、空の List、Structured Field として読めない
    /// (String 以外のメンバーを含む場合を含む)。同節は読めないものをフィールドごと
    /// 無視させるので、区別しない。選ぶなら
    /// [`crate::IncomingSession::accept_with_protocol`] へこの中の 1 つを渡す。
    pub available_protocols: Vec<String>,
}

impl ConnectRequest {
    /// `origin` が `allowed` のどれかと一致するかを返す。`origin` が無ければ `false`。
    ///
    /// 比べ方は**完全一致**。前方一致にすると `https://example.com` が
    /// `https://example.com.evil.com` を通す。ポートを書かない項目
    /// (`https://example.com`) はそのホストの**どのポートとも**一致し、ポートを
    /// 書いた項目 (`https://example.com:8443`) はそのポートとだけ一致する。
    /// 開発中にポートが変わる `http://localhost` を 1 項目で許すための形。
    ///
    /// 大文字小文字は区別する。ブラウザはオリジンを小文字で直列化して送るので、
    /// 一覧も小文字で書くこと。
    ///
    /// ```
    /// # use apus::infrastructure::http3::ConnectRequest;
    /// # let mut request = ConnectRequest::default();
    /// request.origin = Some("http://localhost:3000".to_owned());
    /// assert!(request.matches_origin(&["http://localhost"]));
    /// assert!(!request.matches_origin(&["http://localhost:8080"]));
    /// ```
    #[must_use]
    pub fn matches_origin(&self, allowed: &[&str]) -> bool {
        let Some(origin) = self.origin.as_deref() else {
            return false;
        };
        let bare = strip_port(origin);
        allowed.iter().any(|&entry| entry == origin || entry == bare)
    }
}

/// オリジンの直列形 (`scheme://host[:port]`) から末尾のポートを外す。
///
/// 末尾のコロンから後ろが数字のときだけ落とす。`scheme://` のコロンや、IPv6 の
/// `[::1]` の中のコロンを取り違えない (後ろが `]` で終わるので数字だけにならない)。
fn strip_port(origin: &str) -> &str {
    match origin.rsplit_once(':') {
        Some((head, port)) if !port.is_empty() && port.bytes().all(|b| b.is_ascii_digit()) => {
            head
        }
        _ => origin,
    }
}

/// 拡張 CONNECT を読む。
///
/// HEADERS のフレーム型は、ストリームを振り分けた時点で読み終えている
/// ([`crate::infrastructure::http3::dispatchers`])。ここは長さとペイロードから始める。
pub async fn read_connect_request(receive: &mut quinn::RecvStream) -> Result<ConnectRequest> {
    let payload = read_frame_body_within(receive, MAX_CONNECT_BLOCK_LEN).await?;
    parse_connect_request(&payload)
}

/// 拡張 CONNECT が名乗ってよい `:scheme` (draft-ietf-webtrans-http3-16 §3.2)。
///
/// WebTransport の URI は `https` スキームでしか組み立てられない (W3C WebTransport
/// も同じ)。本クレートのクライアントも、実測したブラウザも、静的索引 23
/// (`:scheme: https`) しか送らない。
const REQUIRED_SCHEME: &str = "https";

/// QPACK のフィールドセクションから疑似ヘッダを取り出す。
///
/// 検証は RFC 9114 の 6 つ。違反はいずれも不正なメッセージ (§4.1.2 は
/// `H3_MESSAGE_ERROR` を求める)。
///
/// - 疑似ヘッダは 1 つずつ (§4.3.1)。**重複を後勝ちで上書きしない。**
///   `:path` を 2 つ載せられると、最初の出現を見る中継や記録層とこちらの判断が
///   食い違う。
/// - 疑似ヘッダは通常フィールドより前 (§4.3.4)。
/// - フィールド名に大文字を含まない (§4.2.2)。
/// - 定義されていない疑似ヘッダを受け取らない (§4.3.3)。
/// - **`:scheme` が要る** (§4.3.1)。必須の疑似ヘッダを欠いた要求は不正。値は
///   [`REQUIRED_SCHEME`] に限る。無くても通していると、`:scheme` を要求する中継が
///   弾く要求をこちらだけが受け入れる形になる。
/// - **`:path` は `/` から始まる** (§4.3.1 と RFC 9110 §4.2.1)。http・https の
///   URI の経路要素は必ず絶対経路なので、そうでない値はワイヤ上の要求として不正。
///   ここを通すと、`:path` で振り分ける応用へ `../secret` や `//evil.example/x` の
///   ような「経路に見えて経路でない」値がそのまま渡る。**振り分けの材料は形を
///   確かめてから渡す。**
/// - **`:authority` は素の権限要素** (§4.3.1、RFC 3986 §3.2)。`:path` と同じ理由。
///   詳細は [`verify_authority`]。
fn parse_connect_request(block: &[u8]) -> Result<ConnectRequest> {
    let mut request = ConnectRequest::default();
    let mut seen = SeenFields::default();
    for line in FieldIterator::new(block)? {
        let line = line?;
        let name = line.name.as_ref();
        let value = read_field_value(&line)?;
        if name.is_empty() {
            // 名前を知らない静的索引。復号器が空の名前で返す印で、ワイヤに空の
            // 名前が載っていたわけではない (リテラルの空名は復号器が弾く)。
            // 通常フィールドとして数え、中身は見ない。
            seen.regular = true;
            continue;
        }
        verify_field_name(name)?;
        if !name.starts_with(b":") {
            seen.regular = true;
            assign_field(&mut request, &mut seen, name, value)?;
            continue;
        }
        if seen.regular {
            return Err(Error::Http3(Http3ErrorCode::MessageError));
        }
        assign_pseudo_header(&mut request, &mut seen, name, value)?;
    }
    if !seen.scheme {
        return Err(Error::Http3(Http3ErrorCode::MessageError));
    }
    request.available_protocols = seen
        .available_protocols
        .and_then(|value| parse_string_list(value.as_bytes()))
        .unwrap_or_default();
    Ok(request)
}

/// 1 度しか現れてはならないフィールドの出現記録。
#[derive(Default)]
struct SeenFields {
    method: bool,
    scheme: bool,
    protocol: bool,
    authority: bool,
    path: bool,
    origin: bool,
    /// 通常フィールドを 1 つでも読んだか。
    regular: bool,
    /// `wt-available-protocols` の行を `, ` で繋いだもの (RFC 9651 §4.2)。
    available_protocols: Option<String>,
}

/// フィールド値を文字列として取り出し、通してよい中身か確かめる。
///
/// 中身の判定は [`accepts_field_value`] が復号の時点で済ませている。値の規則を
/// 呼び出し側に置くと、値を見ない読み手が 1 つできた時点で漏れるので、コーデックに
/// 寄せてある。ここに残るのは UTF-8 として読めるかどうかだけ。obs-text
/// (0x80 以上) はワイヤ上は正当だが、`:path` や `origin` を文字列で持つには
/// UTF-8 でなければならない。
///
/// [`accepts_field_value`]: crate::infrastructure::codecs::qpack::accepts_field_value
fn read_field_value<'a>(line: &'a FieldLine<'a>) -> Result<&'a str> {
    let Ok(value) = core::str::from_utf8(line.value.as_ref()) else {
        return Err(Error::Http3(Http3ErrorCode::MessageError));
    };
    Ok(value)
}

/// フィールド名を確かめる。
///
/// 判定は QPACK 側と同じ `tchar` (RFC 9110 §5.6.2、大文字は RFC 9114 §4.2.2 で
/// 除く)。静的テーブル由来の名前もここを通るので、両方で同じ規則になる。
fn verify_field_name(name: &[u8]) -> Result<()> {
    if accepts_field_name(name) {
        return Ok(());
    }
    Err(Error::Http3(Http3ErrorCode::MessageError))
}

/// 疑似ヘッダを 1 つ書き込む。重複と未定義は不正なメッセージ。
fn assign_pseudo_header(
    request: &mut ConnectRequest,
    seen: &mut SeenFields,
    name: &[u8],
    value: &str,
) -> Result<()> {
    let (slot, target) = match name {
        b":method" => (&mut seen.method, &mut request.method),
        b":authority" => {
            verify_authority(value)?;
            (&mut seen.authority, &mut request.authority)
        }
        b":path" => {
            verify_path(value)?;
            (&mut seen.path, &mut request.path)
        }
        b":protocol" => {
            claim_once(&mut seen.protocol)?;
            request.protocol = Some(value.to_string());
            return Ok(());
        }
        // 保持はしないが値は確かめる。回数だけ数え、重複を通さない。
        b":scheme" => {
            claim_once(&mut seen.scheme)?;
            return verify_scheme(value);
        }
        // 定義されていない疑似ヘッダ (RFC 9114 §4.3.3)。
        _ => return Err(Error::Http3(Http3ErrorCode::MessageError)),
    };
    claim_once(slot)?;
    *target = value.to_string();
    Ok(())
}

/// `:path` が絶対経路かを確かめる。
///
/// http・https の URI の経路要素は必ず `/` で始まる (RFC 9110 §4.2.1)。空でない
/// のに `/` で始まらない値は、ワイヤ上の要求としてそもそも成り立たない。
/// [`ConnectRequest::path`] は応用が振り分けに使う値なので、形を確かめてから渡す。
/// 空は [`crate::application::use_cases::accept_sessions::verify_web_transport_request`]
/// が弾く (RFC 9114 §4.3.1 は空を禁じる)。
///
/// 書く側も同じ関数を通す ([`crate::application::use_cases::open_sessions::write_connect_request`])。
/// 判定を 2 つ書くと必ずずれる。
pub(crate) fn verify_path(value: &str) -> Result<()> {
    if value.is_empty() || value.starts_with('/') {
        return Ok(());
    }
    Err(Error::Http3(Http3ErrorCode::MessageError))
}

/// `:authority` が素の権限要素かを確かめる。
///
/// 弾くのは、権限要素にはどうやっても現れない 6 つのバイトだけ。
///
/// - **`@` は userinfo の区切り** (RFC 3986 §3.2.1)。RFC 9114 §4.3.1 は
///   「権限は http・https の URI について非推奨の userinfo 部分を含んではならない」
///   と定める。本クレートは `:scheme` を https に限っているので無条件に不正。
/// - **`/`・`?`・`#` は権限要素を終わらせる** (RFC 3986 §3.2、§3.3、§3.4)。
///   権限の途中に現れることはありえない。
/// - **空白と水平タブは URI に含まれない。** 値の前後は
///   [`accepts_field_value`] が既に弾いているが、途中は通る。
///
/// [`ConnectRequest::authority`] は応用が仮想ホストの振り分けと 421 の判断に使う値。
/// **振り分けの材料は形を確かめてから渡す** — [`verify_path`] と同じ理由で、
/// 「権限に見えて権限でない」値を応用へ通さない。`good.example@evil.example` を
/// 末尾一致で見る応用も、`good.example/../x` を素通しする応用も現にある。
///
/// **中身の照合はしない。** 持っている名前と突き合わせるのは応用の仕事で、
/// [`ConnectRequest::authority`] の説明にそう書いてある。空も通す —
/// 欠落は [`crate::application::use_cases::accept_sessions::verify_web_transport_request`]
/// が弾く。
///
/// 書く側も同じ関数を通す ([`crate::application::use_cases::open_sessions::write_connect_request`])。
/// 判定を 2 つ書くと必ずずれる。
///
/// [`accepts_field_value`]: crate::infrastructure::codecs::qpack::accepts_field_value
pub(crate) fn verify_authority(value: &str) -> Result<()> {
    if value.bytes().any(|byte| matches!(byte, b'@' | b'/' | b'?' | b'#' | b' ' | b'\t')) {
        return Err(Error::Http3(Http3ErrorCode::MessageError));
    }
    Ok(())
}

/// `:scheme` が [`REQUIRED_SCHEME`] かを確かめる。
fn verify_scheme(value: &str) -> Result<()> {
    if value == REQUIRED_SCHEME {
        return Ok(());
    }
    Err(Error::Http3(Http3ErrorCode::MessageError))
}

/// まだ見ていないことを確かめ、見たことにする。
fn claim_once(slot: &mut bool) -> Result<()> {
    if *slot {
        return Err(Error::Http3(Http3ErrorCode::MessageError));
    }
    *slot = true;
    Ok(())
}

/// 通常フィールドを 1 つ書き込む。知らないヘッダは無視する。
///
/// `origin` は 1 つしか意味を持たない。2 つ載せられると、どちらを見るかで判断が
/// 変わる。照合する側が最初を、こちらが最後を見るような構成を作らせない。
///
/// `wt-available-protocols` は List なので、複数行は繋いで 1 つの値として解く
/// (RFC 9651 §4.2)。繋いだ長さはヘッダブロックの上限で頭打ちになる。
fn assign_field(
    request: &mut ConnectRequest,
    seen: &mut SeenFields,
    name: &[u8],
    value: &str,
) -> Result<()> {
    if name == AVAILABLE_PROTOCOLS_FIELD.as_bytes() {
        let combined = seen.available_protocols.get_or_insert_with(String::new);
        if !combined.is_empty() {
            combined.push_str(", ");
        }
        combined.push_str(value);
        return Ok(());
    }
    if name != b"origin" {
        return Ok(());
    }
    claim_once(&mut seen.origin)?;
    request.origin = Some(value.to_string());
    Ok(())
}

/// 拡張 CONNECT への応答を書く。`protocol` を渡すと `wt-protocol` に載せる。
///
/// 選んだ値が要求の一覧に入っているかは呼び出し側が確かめる
/// ([`crate::IncomingSession::accept_with_protocol`])。
///
/// **期限は省けない。** ここは `accept_session` の繰り返しの中から呼ばれる。窓を
/// 開けない相手に付き合うと、その接続は以後どのセッションも受けられなくなり、
/// 待っているタスクが接続の複製を握るので QUIC 接続ごと残る。
pub async fn write_connect_response(
    send: &mut quinn::SendStream,
    status: u16,
    protocol: Option<&str>,
) -> Result<()> {
    let selected = protocol.map(serialize_string_item).transpose()?;
    let mut buffer = vec![0u8; RESPONSE_BUFFER_LEN + selected.as_ref().map_or(0, String::len)];
    let mut writer = Writer::new(&mut buffer);
    write_response_frame(status, selected.as_deref(), &mut writer)?;
    let written = writer.to_position();
    write_all_within_deadline(send, &buffer[..written]).await?;
    Ok(())
}

/// `:status` と、あれば `wt-protocol` (符号化済みの Item) を載せた HEADERS
/// フレームを組み立てる。
fn write_response_frame(
    status: u16,
    selected: Option<&str>,
    writer: &mut Writer<'_>,
) -> Result<()> {
    let mut block = vec![0u8; RESPONSE_BUFFER_LEN / 2 + selected.map_or(0, str::len)];
    let mut block_writer = Writer::new(&mut block);
    encode_section_prefix(&mut block_writer)?;
    if status == 200 {
        // 200 は静的テーブルにあるので 1 バイトで済む。
        encode_indexed_field(static_indexes::STATUS_200, &mut block_writer)?;
    } else {
        // それ以外は名前だけ参照して値をリテラルで書く。
        let mut text = [0u8; 3];
        let rendered = render_status(status, &mut text);
        encode_named_field(static_indexes::STATUS_200, rendered, &mut block_writer)?;
    }
    if let Some(selected) = selected {
        encode_literal_field(SELECTED_PROTOCOL_FIELD, selected, &mut block_writer)?;
    }
    let block_len = block_writer.to_position();
    encode_http3_frame(&Http3Frame::Headers { block: &block[..block_len] }, writer)?;
    Ok(())
}

/// 3 桁のステータスコードを確保なしで文字列にする。
fn render_status(status: u16, destination: &mut [u8; 3]) -> &str {
    let clamped = status.clamp(100, 999);
    destination[0] = b'0' + (clamped / 100) as u8;
    destination[1] = b'0' + ((clamped / 10) % 10) as u8;
    destination[2] = b'0' + (clamped % 10) as u8;
    core::str::from_utf8(destination).expect("digits are ascii")
}

#[cfg(test)]
mod tests {
    #[test]
    fn matches_origins_exactly_and_ports_only_when_unlisted() {
        let with = |origin: Option<&str>| super::ConnectRequest {
            origin: origin.map(str::to_owned),
            ..super::ConnectRequest::default()
        };
        let allowed = ["https://example.com", "http://localhost:3000", "http://[::1]"];
        for (origin, expected) in [
            (Some("https://example.com"), true),
            (Some("https://example.com:8443"), true),
            (Some("http://localhost:3000"), true),
            (Some("http://localhost:3001"), false),
            (Some("http://localhost"), false),
            (Some("http://[::1]:5173"), true),
            // 前方一致・後方一致で書いたときに通ってしまう形。
            (Some("https://example.com.evil.com"), false),
            (Some("https://evil.example.com"), false),
            (Some("http://example.com"), false),
            (Some("https://example.com:"), false),
            (Some("https://example.com:80x"), false),
            (Some("null"), false),
            (None, false),
        ] {
            assert_eq!(with(origin).matches_origin(&allowed), expected, "{origin:?}");
        }
    }

    use super::*;
    use crate::application::use_cases::open_sessions::{SessionRequest, write_connect_frame};

    /// 試験で要求を組み立てる作業バッファの大きさ。
    const REQUEST_BUFFER_LEN: usize = 1024;
    use crate::infrastructure::codecs::buffers::Reader;
    use crate::infrastructure::codecs::http3_frames::decode_http3_frame;

    #[test]
    fn builds_a_headers_frame_carrying_the_extended_connect() {
        let request = SessionRequest {
            authority: "example.com:4433",
            path: "/echo",
            origin: Some("https://example.com"),
            protocols: &[],
        };
        let mut buffer = [0u8; REQUEST_BUFFER_LEN];
        let mut writer = Writer::new(&mut buffer);
        write_connect_frame(&request, &mut writer).expect("room");
        let written = writer.to_position();

        let mut reader = Reader::new(&buffer[..written]);
        let Http3Frame::Headers { block } = decode_http3_frame(&mut reader).expect("valid frame")
        else {
            panic!("expected a HEADERS frame");
        };
        let fields: Vec<(String, String)> = FieldIterator::new(block)
            .expect("valid prefix")
            .map(|line| {
                let line = line.expect("valid line");
                (
                    String::from_utf8(line.name.to_vec()).expect("utf8"),
                    String::from_utf8(line.value.to_vec()).expect("utf8"),
                )
            })
            .collect();
        assert!(fields.contains(&(":method".into(), "CONNECT".into())));
        assert!(fields.contains(&(":protocol".into(), "webtransport".into())));
        assert!(fields.contains(&(":authority".into(), "example.com:4433".into())));
    }

    /// クライアントが書いた HEADERS フレームからブロックだけを取り出す。
    fn extract_block(request: &SessionRequest<'_>) -> Vec<u8> {
        let mut buffer = [0u8; REQUEST_BUFFER_LEN];
        let mut writer = Writer::new(&mut buffer);
        write_connect_frame(request, &mut writer).expect("room");
        let written = writer.to_position();

        let mut reader = Reader::new(&buffer[..written]);
        let Http3Frame::Headers { block } = decode_http3_frame(&mut reader).expect("valid frame")
        else {
            panic!("expected a HEADERS frame");
        };
        block.to_vec()
    }

    #[test]
    fn reads_back_what_the_client_wrote() {
        let request = SessionRequest {
            authority: "example.com:4433",
            path: "/echo",
            origin: Some("https://example.com"),
            protocols: &[],
        };
        let parsed = parse_connect_request(&extract_block(&request)).expect("valid block");

        assert_eq!(parsed.method, "CONNECT");
        assert_eq!(parsed.protocol.as_deref(), Some("webtransport"));
        assert_eq!(parsed.authority, "example.com:4433");
        assert_eq!(parsed.path, "/echo");
        assert_eq!(parsed.origin.as_deref(), Some("https://example.com"));
    }

    #[test]
    fn rejects_a_field_value_carrying_control_characters() {
        // RFC 9114 §4.1.2。UTF-8 として読めるだけでは足りない。改行を通すと、
        // 受け取った経路をそのまま記録した応用でログ注入が成立する。
        for hostile in ["/echo\nInjected: yes", "/echo\r\n", "/echo\0", "/echo\x7f"] {
            let mut lines = well_formed_lines();
            lines.retain(|(name, _)| *name != ":path");
            lines.insert(3, (":path", hostile));
            assert!(
                parse_connect_request(&build_section(&lines)).is_err(),
                "{hostile:?} must not be accepted"
            );
        }
    }

    /// 前置部と、渡した行をそのまま並べたフィールドセクションを組み立てる。
    ///
    /// **符号化器を通さない。** 符号化器は同じ規則で値を弾くので、通ってしまう形を
    /// 符号化器で組もうとすると組み立て自体が失敗する。相手は符号化器を使わない
    /// のだから、ここも使わない。
    fn build_section(lines: &[(&str, &str)]) -> Vec<u8> {
        // 前置部は必須挿入数 0 とデルタベース 0。
        let mut block = vec![0x00, 0x00];
        for (name, value) in lines {
            // `001` + N=0 + H=0 + 3 ビット前置整数 (名前長)。
            push_prefixed_integer(&mut block, 0b0010_0000, 3, name.len());
            block.extend_from_slice(name.as_bytes());
            // H=0 + 7 ビット前置整数 (値長)。
            push_prefixed_integer(&mut block, 0, 7, value.len());
            block.extend_from_slice(value.as_bytes());
        }
        block
    }

    /// N ビット前置整数を書く (RFC 7541 §5.1)。
    fn push_prefixed_integer(block: &mut Vec<u8>, flags: u8, prefix_bits: u32, value: usize) {
        let ceiling = (1usize << prefix_bits) - 1;
        if value < ceiling {
            block.push(flags | value as u8);
            return;
        }
        block.push(flags | ceiling as u8);
        let mut remainder = value - ceiling;
        while remainder >= 128 {
            block.push((remainder % 128) as u8 | 0x80);
            remainder /= 128;
        }
        block.push(remainder as u8);
    }

    /// 正当な拡張 CONNECT の行。ここから 1 点だけ崩して試す。
    fn well_formed_lines() -> Vec<(&'static str, &'static str)> {
        vec![
            (":method", "CONNECT"),
            (":scheme", "https"),
            (":authority", "example.com:4433"),
            (":path", "/echo"),
            (":protocol", "webtransport"),
            ("origin", "https://example.com"),
        ]
    }

    #[test]
    fn accepts_the_well_formed_shape_it_builds_for_the_other_tests() {
        let parsed = parse_connect_request(&build_section(&well_formed_lines())).expect("valid");
        assert_eq!(parsed.path, "/echo");
        assert_eq!(parsed.origin.as_deref(), Some("https://example.com"));
    }

    #[test]
    fn rejects_a_repeated_pseudo_header() {
        // RFC 9114 §4.3.1。後勝ちで上書きすると、最初の出現を見る中継や記録層と
        // こちらの判断が食い違う。`:path` を 2 つ載せる形がそれ。
        let mut lines = well_formed_lines();
        lines.push((":path", "/elsewhere"));
        assert!(matches!(
            parse_connect_request(&build_section(&lines)),
            Err(Error::Http3(Http3ErrorCode::MessageError))
        ));
    }

    #[test]
    fn rejects_a_repeated_origin() {
        // 照合する側が最初を、こちらが最後を見る構成を作らせない。
        let mut lines = well_formed_lines();
        lines.push(("origin", "https://evil.example"));
        assert!(parse_connect_request(&build_section(&lines)).is_err());
    }

    #[test]
    fn rejects_a_pseudo_header_after_a_regular_field() {
        // RFC 9114 §4.3.4。
        let lines = vec![
            (":method", "CONNECT"),
            ("origin", "https://example.com"),
            (":path", "/echo"),
        ];
        assert!(matches!(
            parse_connect_request(&build_section(&lines)),
            Err(Error::Http3(Http3ErrorCode::MessageError))
        ));
    }

    #[test]
    fn rejects_a_response_pseudo_header_sent_by_index() {
        // `:status` は静的テーブルの索引で送れる。名前を引けないと通常
        // フィールドとして数えられ、RFC 9114 §4.3.3 の判定を素通りする。
        // 疑似ヘッダの並びの中に置く。順序違反ではなく「要求に載ってはならない
        // 疑似ヘッダ」として弾かれること。表に無いと空の名前になり、通常
        // フィールドとして数えられて素通りする。
        let mut block = vec![0x00, 0x00];
        for (name, value) in well_formed_lines() {
            if name == "origin" {
                // 索引 63 は `:status: 100`。`1` + T=1 + 6 ビット前置整数。
                push_prefixed_integer(&mut block, 0b1100_0000, 6, 63);
            }
            push_prefixed_integer(&mut block, 0b0010_0000, 3, name.len());
            block.extend_from_slice(name.as_bytes());
            push_prefixed_integer(&mut block, 0, 7, value.len());
            block.extend_from_slice(value.as_bytes());
        }

        assert!(matches!(
            parse_connect_request(&block),
            Err(Error::Http3(Http3ErrorCode::MessageError))
        ));
    }

    #[test]
    fn rejects_an_undefined_pseudo_header() {
        // RFC 9114 §4.3.3。
        let mut lines = well_formed_lines();
        lines.insert(0, (":made-up", "1"));
        assert!(matches!(
            parse_connect_request(&build_section(&lines)),
            Err(Error::Http3(Http3ErrorCode::MessageError))
        ));
    }

    #[test]
    fn rejects_an_uppercase_field_name() {
        // RFC 9114 §4.2.2。QPACK 側でも弾いているので、そこで先に落ちる。
        let mut lines = well_formed_lines();
        lines.push(("Origin", "https://example.com"));
        assert!(parse_connect_request(&build_section(&lines)).is_err());
    }

    #[test]
    fn rejects_an_origin_padded_with_whitespace() {
        // 照合する側が trim する応用では、素通りさせると意味が変わる。値の規則
        // そのものは `qpack::accepts_field_value` の試験で固定してある。
        for padded in [" https://example.com", "https://example.com ", "\thttps://x", " "] {
            let mut lines = well_formed_lines();
            lines.retain(|(name, _)| *name != "origin");
            lines.push(("origin", padded));
            assert!(
                parse_connect_request(&build_section(&lines)).is_err(),
                "{padded:?} must not be accepted"
            );
        }
    }

    #[test]
    fn rejects_a_path_that_is_not_an_absolute_path() {
        // RFC 9110 §4.2.1。http・https の URI の経路要素は必ず `/` で始まる。
        // 通すと、`:path` で振り分ける応用へ「経路に見えて経路でない」値が渡る。
        for hostile in [
            "../secret",
            "..\\secret",
            "echo",
            "https://evil.example/echo",
            "*",
            "%2e%2e/secret",
        ] {
            let mut lines = well_formed_lines();
            lines.retain(|(name, _)| *name != ":path");
            lines.insert(3, (":path", hostile));
            assert!(
                matches!(
                    parse_connect_request(&build_section(&lines)),
                    Err(Error::Http3(Http3ErrorCode::MessageError))
                ),
                "{hostile:?} must not be accepted as a path"
            );
        }
    }

    #[test]
    fn keeps_accepting_the_paths_a_request_may_carry() {
        // 弾きすぎないこと。問い合わせも素片も断片も `/` から始まるかぎり正当で、
        // 中身の解釈は応用の仕事。
        for allowed in ["/", "/echo", "/a/deep/path", "/echo?token=1", "//evil.example"] {
            let mut lines = well_formed_lines();
            lines.retain(|(name, _)| *name != ":path");
            lines.insert(3, (":path", allowed));
            let parsed = parse_connect_request(&build_section(&lines))
                .unwrap_or_else(|error| panic!("{allowed:?} must be accepted, got {error:?}"));
            assert_eq!(parsed.path, allowed);
        }
    }

    #[test]
    fn rejects_an_authority_that_is_not_a_bare_host() {
        // RFC 9114 §4.3.1 と RFC 3986 §3.2。`:authority` は応用が仮想ホストの
        // 振り分けと 421 の判断に使う値なので、`:path` と同じく形を確かめてから
        // 渡す。userinfo を通すと `good.example@evil.example` を末尾一致で見る
        // 応用が、経路の区切りを通すと `good.example/../x` を素通しする応用が、
        // それぞれ別のホストの許可を得たことになる。
        for hostile in [
            "good.example@evil.example",
            "evil.example/good.example",
            "good.example/../evil.example",
            "good.example?x=1",
            "good.example#fragment",
            "good example",
            "good.example\t:443",
        ] {
            let mut lines = well_formed_lines();
            lines.retain(|(name, _)| *name != ":authority");
            lines.insert(2, (":authority", hostile));
            assert!(
                matches!(
                    parse_connect_request(&build_section(&lines)),
                    Err(Error::Http3(Http3ErrorCode::MessageError))
                ),
                "{hostile:?} must not be accepted as an authority"
            );
        }
    }

    #[test]
    fn keeps_accepting_the_authorities_a_request_may_carry() {
        // 弾きすぎないこと。ブラウザが送るのは `host` か `host:port` で、IPv6 は
        // 角括弧に入る。ここを落とすと本物のブラウザが 1 つも通らない。
        for allowed in [
            "example.com",
            "example.com:4433",
            "127.0.0.1:4433",
            "[::1]:4433",
            "localhost",
            "xn--r8jz45g.example:443",
        ] {
            let mut lines = well_formed_lines();
            lines.retain(|(name, _)| *name != ":authority");
            lines.insert(2, (":authority", allowed));
            let parsed = parse_connect_request(&build_section(&lines))
                .unwrap_or_else(|error| panic!("{allowed:?} must be accepted, got {error:?}"));
            assert_eq!(parsed.authority, allowed);
        }
    }

    #[test]
    fn requires_the_scheme_pseudo_header() {
        // RFC 9114 §4.3.1 は必須の疑似ヘッダを欠いた要求を不正とする。無くても
        // 通していると、`:scheme` を要求する中継が弾く要求をこちらだけが受ける。
        let mut lines = well_formed_lines();
        lines.retain(|(name, _)| *name != ":scheme");
        assert!(matches!(
            parse_connect_request(&build_section(&lines)),
            Err(Error::Http3(Http3ErrorCode::MessageError))
        ));
    }

    #[test]
    fn rejects_a_scheme_that_is_not_https() {
        // WebTransport の URI は https でしか組み立てられない。
        for hostile in ["http", "ftp", "HTTPS", ""] {
            let mut lines = well_formed_lines();
            lines.retain(|(name, _)| *name != ":scheme");
            lines.insert(1, (":scheme", hostile));
            assert!(
                matches!(
                    parse_connect_request(&build_section(&lines)),
                    Err(Error::Http3(Http3ErrorCode::MessageError))
                ),
                "{hostile:?} must not be accepted as a scheme"
            );
        }
    }

    #[test]
    fn leaves_the_origin_absent_when_the_client_omitted_it() {
        let request = SessionRequest { authority: "example.com", path: "/", origin: None, protocols: &[] };
        let parsed = parse_connect_request(&extract_block(&request)).expect("valid block");
        assert_eq!(parsed.origin, None);
    }

    #[test]
    fn renders_a_status_without_allocating() {
        let mut buffer = [0u8; 3];
        assert_eq!(render_status(200, &mut buffer), "200");
        assert_eq!(render_status(404, &mut buffer), "404");
        assert_eq!(render_status(503, &mut buffer), "503");
        // 3 桁に収まらない値は範囲へ丸める。
        assert_eq!(render_status(7, &mut buffer), "100");
        assert_eq!(render_status(u16::MAX, &mut buffer), "999");
    }

    #[test]
    fn round_trips_a_two_hundred_response() {
        let mut buffer = [0u8; RESPONSE_BUFFER_LEN];
        let mut writer = Writer::new(&mut buffer);
        write_response_frame(200, None, &mut writer).expect("room");
        let written = writer.to_position();

        let mut reader = Reader::new(&buffer[..written]);
        let Http3Frame::Headers { block } = decode_http3_frame(&mut reader).expect("valid frame")
        else {
            panic!("expected a HEADERS frame");
        };
        assert_eq!(find_status(block).expect("has status"), 200);
    }

    #[test]
    fn reads_back_the_protocols_the_client_offered() {
        let request = SessionRequest {
            authority: "example.com",
            path: "/",
            origin: None,
            protocols: &["echo/2", "echo/1"],
        };
        let parsed = parse_connect_request(&extract_block(&request)).expect("valid block");
        assert_eq!(parsed.available_protocols, ["echo/2", "echo/1"]);
    }

    #[test]
    fn joins_protocol_offers_split_across_lines() {
        // RFC 9651 §4.2: 同名の行は `,` で繋いでから解く。
        let mut lines = well_formed_lines();
        lines.push(("wt-available-protocols", r#""a""#));
        lines.push(("wt-available-protocols", r#""b";q=1"#));
        let parsed = parse_connect_request(&build_section(&lines)).expect("valid");
        assert_eq!(parsed.available_protocols, ["a", "b"]);
    }

    #[test]
    fn ignores_a_protocol_offer_that_is_not_a_list_of_strings() {
        // draft-ietf-webtrans-http3-16 §3.3: フィールドごと無視する。要求は通す。
        for hostile in [r#""a", b"#, r#""a","#, "a", r#""a";P=1"#] {
            let mut lines = well_formed_lines();
            lines.push(("wt-available-protocols", hostile));
            let parsed = parse_connect_request(&build_section(&lines)).expect("still valid");
            assert!(parsed.available_protocols.is_empty(), "{hostile:?}");
        }
    }

    /// 応答フレームを組み、ブロックを取り出す。
    fn build_response_block(status: u16, selected: Option<&str>) -> Vec<u8> {
        let mut buffer = [0u8; RESPONSE_BUFFER_LEN];
        let mut writer = Writer::new(&mut buffer);
        write_response_frame(status, selected, &mut writer).expect("room");
        let written = writer.to_position();
        let mut reader = Reader::new(&buffer[..written]);
        let Http3Frame::Headers { block } = decode_http3_frame(&mut reader).expect("valid frame")
        else {
            panic!("expected a HEADERS frame");
        };
        block.to_vec()
    }

    #[test]
    fn round_trips_the_selected_protocol() {
        let block = build_response_block(200, Some(r#""echo/1""#));
        assert_eq!(find_status(&block).expect("has status"), 200);
        assert_eq!(find_selected_protocol(&block).expect("valid"), Some("echo/1".to_string()));
        assert_eq!(find_selected_protocol(&build_response_block(200, None)).expect("valid"), None);
    }

    #[test]
    fn ignores_a_selected_protocol_that_is_not_a_single_string() {
        // 応答は前置部・`:status`・`wt-protocol` の順に手で組む。相手は符号化器を使わない。
        for values in [vec!["echo"], vec![r#""a", "b""#], vec![r#""a""#, r#""a""#]] {
            let mut lines = vec![(":status", "200")];
            lines.extend(values.iter().map(|value| ("wt-protocol", *value)));
            let block = build_section(&lines);
            assert_eq!(find_selected_protocol(&block).expect("valid"), None, "{values:?}");
        }
    }

    #[test]
    fn round_trips_a_rejection_response() {
        for status in [400u16, 404, 500] {
            let mut buffer = [0u8; RESPONSE_BUFFER_LEN];
            let mut writer = Writer::new(&mut buffer);
            write_response_frame(status, None, &mut writer).expect("room");
            let written = writer.to_position();

            let mut reader = Reader::new(&buffer[..written]);
            let Http3Frame::Headers { block } =
                decode_http3_frame(&mut reader).expect("valid frame")
            else {
                panic!("expected a HEADERS frame");
            };
            assert_eq!(find_status(block).expect("has status"), status);
        }
    }

    // 性質テスト (#21)。相手が送るバイト列は任意なので、決め打ちの例だけでなく
    // 生成した入力で「panic しない」「符号化して戻せば元に戻る」を確かめる。
    proptest::proptest! {
        #[test]
        fn parses_any_block_without_panicking(bytes in proptest::collection::vec(proptest::num::u8::ANY, 0..512)) {
            let _ = super::parse_connect_request(&bytes);
        }

        #[test]
        fn reads_back_every_connect_request_it_writes(
            authority in "[a-z0-9.-]{1,30}(:[0-9]{1,5})?",
            path in "/[a-zA-Z0-9/._~%-]{0,40}",
            origin in proptest::option::of("https://[a-z]{1,10}\\.example(:[0-9]{1,5})?"),
            protocols in proptest::collection::vec("[a-z0-9-]{1,10}", 0..4),
        ) {
            use crate::application::use_cases::open_sessions::{SessionRequest, encode_connect_frame};
            use crate::infrastructure::codecs::buffers::Reader;
            use crate::infrastructure::codecs::http3_frames::{Http3Frame, decode_http3_frame};
            let protocols: Vec<&str> = protocols.iter().map(String::as_str).collect();
            let request = SessionRequest {
                authority: &authority,
                path: &path,
                origin: origin.as_deref(),
                protocols: &protocols,
            };
            let frame = encode_connect_frame(&request).expect("encodes");
            let mut reader = Reader::new(&frame);
            let Http3Frame::Headers { block } = decode_http3_frame(&mut reader).expect("decodes") else {
                return Err(proptest::test_runner::TestCaseError::fail("not HEADERS"));
            };
            let parsed = super::parse_connect_request(block).expect("parses");
            proptest::prop_assert_eq!(parsed.authority, authority);
            proptest::prop_assert_eq!(parsed.path, path);
            proptest::prop_assert_eq!(parsed.origin, origin);
            proptest::prop_assert_eq!(parsed.available_protocols, protocols);
        }
    }
}

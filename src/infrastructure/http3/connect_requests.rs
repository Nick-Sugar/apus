//! 拡張 CONNECT (RFC 9220) の送受信。
//!
//! WebTransport のセッションは、クライアントが開いた双方向ストリーム上の
//! `:method = CONNECT` / `:protocol = webtransport` から始まる
//! (draft-ietf-webtrans-http3-16 §3.2)。そのストリーム ID がそのままセッション ID になり、
//! ストリームはセッションが終わるまで開いたままになる。

use crate::application::use_cases::open_sessions::SessionRequest;
use crate::domain::errors::{Error, Http3ErrorCode, Result};
use crate::infrastructure::codecs::buffers::Writer;
use crate::infrastructure::codecs::http3_frames::{Http3Frame, encode_http3_frame, frame_types};
use crate::infrastructure::codecs::qpack::{
    FieldIterator, encode_indexed_field, encode_named_field, encode_section_prefix, find_status,
    static_indexes,
};
use crate::infrastructure::http3::readers::{read_frame, read_frame_body};

/// 拡張 CONNECT リクエストを組み立てる作業バッファの大きさ。
const REQUEST_BUFFER_LEN: usize = 1024;

/// 応答を組み立てる作業バッファの大きさ。
const RESPONSE_BUFFER_LEN: usize = 128;

/// 拡張 CONNECT を送り、応答の `:status` を返す。
///
/// 応答が 2xx ならセッションが確立する。判定そのものはドメイン側
/// ([`crate::domain::entities::sessions::Session::record_connect_response`]) が行う。
pub async fn send_connect_request(
    send: &mut quinn::SendStream,
    receive: &mut quinn::RecvStream,
    request: &SessionRequest<'_>,
) -> Result<u16> {
    let mut buffer = [0u8; REQUEST_BUFFER_LEN];
    let mut writer = Writer::new(&mut buffer);
    crate::application::use_cases::open_sessions::write_connect_frame(request, &mut writer)?;
    let written = writer.to_position();
    send.write_all(&buffer[..written]).await?;

    read_response_status(receive).await
}

/// 応答の HEADERS フレームを読み、`:status` を取り出す。
///
/// CONNECT の応答より前に他のフレームが来ることは許されない
/// (RFC 9114 §4.1)。来たら `H3_FRAME_UNEXPECTED`。
async fn read_response_status(receive: &mut quinn::RecvStream) -> Result<u16> {
    let (frame_type, payload) = read_frame(receive).await?;
    if frame_type != frame_types::HEADERS {
        return Err(Error::Http3(Http3ErrorCode::FrameUnexpected));
    }
    Ok(find_status(&payload)?)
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
    pub authority: String,
    /// `:path`。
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
    pub origin: Option<String>,
}

/// 拡張 CONNECT を読む。
///
/// HEADERS のフレーム型は、ストリームを振り分けた時点で読み終えている
/// ([`crate::infrastructure::http3::dispatchers`])。ここは長さとペイロードから始める。
pub async fn read_connect_request(receive: &mut quinn::RecvStream) -> Result<ConnectRequest> {
    let payload = read_frame_body(receive).await?;
    parse_connect_request(&payload)
}

/// QPACK のフィールドセクションから疑似ヘッダを取り出す。
fn parse_connect_request(block: &[u8]) -> Result<ConnectRequest> {
    let mut request = ConnectRequest::default();
    for line in FieldIterator::new(block)? {
        let line = line?;
        let Ok(value) = core::str::from_utf8(line.value.as_ref()) else {
            return Err(Error::Http3(Http3ErrorCode::MessageError));
        };
        if !accepts_field_value(value) {
            return Err(Error::Http3(Http3ErrorCode::MessageError));
        }
        assign_field(&mut request, line.name.as_ref(), value);
    }
    Ok(request)
}

/// フィールド値として通してよい文字だけかを確かめる。
///
/// RFC 9114 §4.1.2 は、制御文字を含むフィールドを不正なメッセージとして
/// 扱うことを求める。UTF-8 として読めるだけでは足りない。改行や NUL を通すと、
/// 受け取った `:path` や `origin` をそのまま記録した応用でログ注入が成立する。
///
/// 水平タブは許される (RFC 9110 §5.5)。それ以外の C0 と DEL は弾く。
fn accepts_field_value(value: &str) -> bool {
    !value
        .bytes()
        .any(|byte| (byte < 0x20 && byte != b'\t') || byte == 0x7f)
}

/// 1 つのフィールド行を要求へ書き込む。未知のヘッダは無視する。
fn assign_field(request: &mut ConnectRequest, name: &[u8], value: &str) {
    match name {
        b":method" => request.method = value.to_string(),
        b":protocol" => request.protocol = Some(value.to_string()),
        b":authority" => request.authority = value.to_string(),
        b":path" => request.path = value.to_string(),
        b"origin" => request.origin = Some(value.to_string()),
        _ => {}
    }
}

/// 拡張 CONNECT への応答を書く。
pub async fn write_connect_response(
    send: &mut quinn::SendStream,
    status: u16,
) -> Result<()> {
    let mut buffer = [0u8; RESPONSE_BUFFER_LEN];
    let mut writer = Writer::new(&mut buffer);
    write_response_frame(status, &mut writer)?;
    let written = writer.to_position();
    send.write_all(&buffer[..written]).await?;
    Ok(())
}

/// `:status` だけの HEADERS フレームを組み立てる。
fn write_response_frame(status: u16, writer: &mut Writer<'_>) -> Result<()> {
    let mut block = [0u8; 32];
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
    use super::*;
    use crate::application::use_cases::open_sessions::write_connect_frame;
    use crate::infrastructure::codecs::buffers::Reader;
    use crate::infrastructure::codecs::http3_frames::decode_http3_frame;

    #[test]
    fn builds_a_headers_frame_carrying_the_extended_connect() {
        let request = SessionRequest {
            authority: "example.com:4433",
            path: "/echo",
            origin: Some("https://example.com"),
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
            let request = SessionRequest {
                authority: "example.com:4433",
                path: hostile,
                origin: None,
            };
            assert!(
                matches!(
                    parse_connect_request(&extract_block(&request)),
                    Err(Error::Http3(Http3ErrorCode::MessageError))
                ),
                "{hostile:?} must not be accepted"
            );
        }
    }

    #[test]
    fn keeps_accepting_a_horizontal_tab() {
        // 水平タブはフィールド値として正当 (RFC 9110 §5.5)。弾きすぎない。
        assert!(accepts_field_value("a\tb"));
        assert!(accepts_field_value(""));
        assert!(!accepts_field_value("a\nb"));
    }

    #[test]
    fn leaves_the_origin_absent_when_the_client_omitted_it() {
        let request = SessionRequest { authority: "example.com", path: "/", origin: None };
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
        write_response_frame(200, &mut writer).expect("room");
        let written = writer.to_position();

        let mut reader = Reader::new(&buffer[..written]);
        let Http3Frame::Headers { block } = decode_http3_frame(&mut reader).expect("valid frame")
        else {
            panic!("expected a HEADERS frame");
        };
        assert_eq!(find_status(block).expect("has status"), 200);
    }

    #[test]
    fn round_trips_a_rejection_response() {
        for status in [400u16, 404, 500] {
            let mut buffer = [0u8; RESPONSE_BUFFER_LEN];
            let mut writer = Writer::new(&mut buffer);
            write_response_frame(status, &mut writer).expect("room");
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
}

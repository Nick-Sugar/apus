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
    FieldIterator, FieldLine, accepts_field_name, encode_indexed_field, encode_named_field,
    encode_section_prefix, find_status, static_indexes,
};
use crate::infrastructure::http3::readers::{read_frame, read_frame_body_within};

/// 拡張 CONNECT リクエストを組み立てる作業バッファの大きさ。
const REQUEST_BUFFER_LEN: usize = 1024;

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

    // 期限を置く。CONNECT を受け取って応答しないサーバに、`open_session` を
    // 永久に握らせない。生存確認を入れているのでアイドルタイムアウトでは解けない。
    tokio::time::timeout(RESPONSE_DEADLINE, read_response_status(receive))
        .await
        .map_err(|_| Error::Http3(Http3ErrorCode::RequestIncomplete))?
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
    ///
    /// **本クレートは照合しない。** SNI とも証明書とも突き合わせていないので、
    /// ここに入るのは「相手がそう名乗った」以上の意味を持たない。仮想ホストで
    /// 振り分けるなら、自分が持つ名前の一覧と突き合わせること。突き合わせないと、
    /// 1 つの証明書で受けている別のホスト向けの経路へ入り込める。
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
    let payload = read_frame_body_within(receive, MAX_CONNECT_BLOCK_LEN).await?;
    parse_connect_request(&payload)
}

/// QPACK のフィールドセクションから疑似ヘッダを取り出す。
///
/// 検証は RFC 9114 の 4 つ。違反はいずれも不正なメッセージ (§4.1.2 は
/// `H3_MESSAGE_ERROR` を求める)。
///
/// - 疑似ヘッダは 1 つずつ (§4.3.1)。**重複を後勝ちで上書きしない。**
///   `:path` を 2 つ載せられると、最初の出現を見る中継や記録層とこちらの判断が
///   食い違う。
/// - 疑似ヘッダは通常フィールドより前 (§4.3.4)。
/// - フィールド名に大文字を含まない (§4.2.2)。
/// - 定義されていない疑似ヘッダを受け取らない (§4.3.3)。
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
}

/// フィールド値を文字列として取り出し、通してよい中身か確かめる。
fn read_field_value<'a>(line: &'a FieldLine<'a>) -> Result<&'a str> {
    let Ok(value) = core::str::from_utf8(line.value.as_ref()) else {
        return Err(Error::Http3(Http3ErrorCode::MessageError));
    };
    if !accepts_field_value(value) {
        return Err(Error::Http3(Http3ErrorCode::MessageError));
    }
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
        b":authority" => (&mut seen.authority, &mut request.authority),
        b":path" => (&mut seen.path, &mut request.path),
        b":protocol" => {
            claim_once(&mut seen.protocol)?;
            request.protocol = Some(value.to_string());
            return Ok(());
        }
        // 定義済みだが保持しない。回数だけ数え、重複を通さない。
        b":scheme" => return claim_once(&mut seen.scheme),
        // 定義されていない疑似ヘッダ (RFC 9114 §4.3.3)。
        _ => return Err(Error::Http3(Http3ErrorCode::MessageError)),
    };
    claim_once(slot)?;
    *target = value.to_string();
    Ok(())
}

/// まだ見ていないことを確かめ、見たことにする。
fn claim_once(slot: &mut bool) -> Result<()> {
    if *slot {
        return Err(Error::Http3(Http3ErrorCode::MessageError));
    }
    *slot = true;
    Ok(())
}

/// フィールド値として通してよい中身かを確かめる。
///
/// 2 つ見る。
///
/// **制御文字を含まないこと。** RFC 9114 §4.1.2 は「フィールド名や値に不正な
/// 文字を含む」ものを不正なメッセージに数える。UTF-8 として読めるだけでは
/// 足りない。改行や NUL を通すと、受け取った `:path` や `origin` をそのまま
/// 記録した応用でログ注入が成立する。値の**途中**の水平タブは許す。
///
/// **前後に空白を持たないこと。** RFC 9110 §5.5 の ABNF は
/// `field-content = field-vchar [ 1*( SP / HTAB / field-vchar ) field-vchar ]` で、
/// 前後が空白の値はそもそも field-value として成り立たない。同節は
/// 「フィールド値は前後の空白を含まない。ある版の HTTP がそれを許す場合、
/// 解析側は評価の前に取り除かなければならない」と述べる。
///
/// **ここでは取り除かずに弾く。** RFC 9114 §4.1.2 は空白を明示的に挙げて
/// いないので、これは要求より厳しい。理由は、取り除く実装と取り除かない実装で
/// 同じバイト列の意味が変わるため。`origin` を照合する側と中継する側で判断が
/// 割れる余地を残さない。黙って書き換えて渡すより、受け取らないほうがよい。
fn accepts_field_value(value: &str) -> bool {
    let bytes = value.as_bytes();
    if matches!(bytes.first(), Some(b' ' | b'\t')) || matches!(bytes.last(), Some(b' ' | b'\t')) {
        return false;
    }
    !bytes.iter().any(|byte| (*byte < 0x20 && *byte != b'\t') || *byte == 0x7f)
}

/// 通常フィールドを 1 つ書き込む。知らないヘッダは無視する。
///
/// `origin` は 1 つしか意味を持たない。2 つ載せられると、どちらを見るかで判断が
/// 変わる。照合する側が最初を、こちらが最後を見るような構成を作らせない。
fn assign_field(
    request: &mut ConnectRequest,
    seen: &mut SeenFields,
    name: &[u8],
    value: &str,
) -> Result<()> {
    if name != b"origin" {
        return Ok(());
    }
    claim_once(&mut seen.origin)?;
    request.origin = Some(value.to_string());
    Ok(())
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

    /// 前置部と、渡した行をそのまま並べたフィールドセクションを組み立てる。
    fn build_section(lines: &[(&str, &str)]) -> Vec<u8> {
        let mut buffer = [0u8; REQUEST_BUFFER_LEN];
        let mut writer = Writer::new(&mut buffer);
        encode_section_prefix(&mut writer).expect("room");
        for (name, value) in lines {
            crate::infrastructure::codecs::qpack::encode_literal_field(name, value, &mut writer)
                .expect("room");
        }
        let written = writer.to_position();
        buffer[..written].to_vec()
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
        let mut buffer = [0u8; REQUEST_BUFFER_LEN];
        let written = {
            let mut writer = Writer::new(&mut buffer);
            encode_section_prefix(&mut writer).expect("room");
            // 疑似ヘッダの並びの中に置く。順序違反ではなく「要求に載ってはならない
            // 疑似ヘッダ」として弾かれること。表に無いと空の名前になり、通常
            // フィールドとして数えられて素通りする。
            for (name, value) in well_formed_lines() {
                if name == "origin" {
                    // 索引 63 は `:status: 100`。
                    encode_indexed_field(63, &mut writer).expect("room");
                }
                crate::infrastructure::codecs::qpack::encode_literal_field(
                    name, value, &mut writer,
                )
                .expect("room");
            }
            writer.to_position()
        };

        assert!(matches!(
            parse_connect_request(&buffer[..written]),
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
    fn keeps_accepting_a_horizontal_tab_inside_a_value() {
        // 値の途中の空白は field-content に含まれる (RFC 9110 §5.5)。弾きすぎない。
        assert!(accepts_field_value("a\tb"));
        assert!(accepts_field_value("a b"));
        assert!(accepts_field_value(""));
        assert!(!accepts_field_value("a\nb"));
    }

    #[test]
    fn refuses_a_value_padded_with_whitespace() {
        // 前後の空白は field-value として成り立たない (RFC 9110 §5.5 の ABNF)。
        // 取り除く実装と取り除かない実装で同じバイト列の意味が変わるので、
        // 書き換えて渡すのではなく受け取らない。
        assert!(!accepts_field_value(" https://example.com"));
        assert!(!accepts_field_value("https://example.com "));
        assert!(!accepts_field_value("\thttps://example.com"));
        assert!(!accepts_field_value("https://example.com\t"));
        assert!(!accepts_field_value(" "));
    }

    #[test]
    fn rejects_an_origin_padded_with_whitespace() {
        // 照合する側が trim する応用では、素通りさせると意味が変わる。
        let mut lines = well_formed_lines();
        lines.retain(|(name, _)| *name != "origin");
        lines.push(("origin", " https://example.com"));
        assert!(matches!(
            parse_connect_request(&build_section(&lines)),
            Err(Error::Http3(Http3ErrorCode::MessageError))
        ));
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

//! ドメインのエラー表現。
//!
//! QUIC と TLS の失敗は quinn / rustls の型をそのまま包む。独自コードへ潰すと
//! 原因の切り分けができなくなるため、[`std::error::Error::source`] で元の型まで
//! 辿れるようにしておく。

use core::fmt;

/// クレート共通の [`core::result::Result`] エイリアス。
pub type Result<T> = core::result::Result<T, Error>;

/// HTTP/3 エラーコード。
///
/// 値は IANA の "HTTP/3 Error Codes" レジストリに従う。0x0108 以降は名前と値が
/// 一段ずれやすい (`H3_ID_ERROR` が 0x0108 で `H3_SETTINGS_ERROR` は 0x0109) ので、
/// 各項に値を明記してある。
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Http3ErrorCode {
    /// 0x0033 データグラムの扱いに関する違反。
    DatagramError,
    /// 0x0100 正常終了。
    NoError,
    /// 0x0101 一般的なプロトコル違反。
    GeneralProtocolError,
    /// 0x0102 実装内部の障害。
    InternalError,
    /// 0x0103 禁止されたストリームの生成。
    StreamCreationError,
    /// 0x0104 必須の一方向ストリームが閉じられた。
    ClosedCriticalStream,
    /// 0x0105 想定外のフレームを受信した。
    FrameUnexpected,
    /// 0x0106 フレームの内容が不正。
    FrameError,
    /// 0x0107 送信レートが過大。
    ExcessiveLoad,
    /// 0x0108 プッシュ ID かストリーム ID が不正。
    IdError,
    /// 0x0109 SETTINGS の内容が不正。
    SettingsError,
    /// 0x010a 制御ストリームの最初のフレームが SETTINGS ではなかった。
    MissingSettings,
    /// 0x010b 未処理のリクエストを拒否した。
    RequestRejected,
    /// 0x010c リクエストが取り消された。
    RequestCancelled,
    /// 0x010d メッセージが完結する前にストリームが閉じた。
    RequestIncomplete,
    /// 0x010e リクエストまたはレスポンスが不正。
    MessageError,
    /// 0x010f CONNECT 先への接続に失敗。
    ConnectError,
    /// 0x0110 HTTP/3 では処理できないため下位バージョンへ退避すべき。
    VersionFallback,
    /// 0x0200 フィールドセクションを解けなかった (RFC 9204 §6 の
    /// `QPACK_DECOMPRESSION_FAILED`)。
    QpackDecompressionFailed,
    /// 0x0201 エンコーダストリームの命令を解釈できなかった (RFC 9204 §6 の
    /// `QPACK_ENCODER_STREAM_ERROR`)。
    QpackEncoderStreamError,
    /// 0x0202 デコーダストリームの命令を解釈できなかった (RFC 9204 §6 の
    /// `QPACK_DECODER_STREAM_ERROR`)。
    QpackDecoderStreamError,
    /// 0x0817b3dd アプリケーションプロトコルの交渉に失敗した
    /// (draft-ietf-webtrans-http3-16 §3.3、§9.5 の `WT_ALPN_ERROR`)。
    ///
    /// 応用の符号ではなく HTTP/3 の符号。WT_CLOSE_SESSION に載せる応用の符号とは
    /// 別の空間なので、CONNECT ストリームのリセットに使う。
    AlpnError,
    /// 0x045d4487 セッション単位のフロー制御に違反した
    /// (draft-ietf-webtrans-http3-16 §5.6、§9.5 の `WT_FLOW_CONTROL_ERROR`)。
    ///
    /// [`Http3ErrorCode::AlpnError`] と同じく HTTP/3 の符号。CONNECT ストリームの
    /// リセットでセッションを閉じるのに使う。
    FlowControlError,
}

impl Http3ErrorCode {
    /// ワイヤ上の 62 ビット整数値へ変換する。
    pub const fn to_u64(self) -> u64 {
        match self {
            Self::DatagramError => 0x0033,
            Self::NoError => 0x0100,
            Self::GeneralProtocolError => 0x0101,
            Self::InternalError => 0x0102,
            Self::StreamCreationError => 0x0103,
            Self::ClosedCriticalStream => 0x0104,
            Self::FrameUnexpected => 0x0105,
            Self::FrameError => 0x0106,
            Self::ExcessiveLoad => 0x0107,
            Self::IdError => 0x0108,
            Self::SettingsError => 0x0109,
            Self::MissingSettings => 0x010a,
            Self::RequestRejected => 0x010b,
            Self::RequestCancelled => 0x010c,
            Self::RequestIncomplete => 0x010d,
            Self::MessageError => 0x010e,
            Self::ConnectError => 0x010f,
            Self::VersionFallback => 0x0110,
            Self::QpackDecompressionFailed => 0x0200,
            Self::QpackEncoderStreamError => 0x0201,
            Self::QpackDecoderStreamError => 0x0202,
            Self::AlpnError => 0x0817_b3dd,
            Self::FlowControlError => 0x045d_4487,
        }
    }
}

/// ワイヤフォーマットの符号化・復号で起きうる失敗。
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum CodecError {
    /// 入力が途中で尽きた。
    UnexpectedEnd,
    /// 出力バッファが足りない。
    BufferTooSmall,
    /// 可変長整数が 62 ビットに収まらない。
    VarIntOverflow,
    /// 予約ビットや長さフィールドが仕様に反する。
    MalformedField,
    /// QPACK のテーブル参照が不正。存在しない静的索引 (RFC 9204 §3.1)、動的
    /// テーブルへの参照 (§2.2.3)、0 でない Required Insert Count (§4.5.1.1)。
    ///
    /// 動的テーブルの容量を 0 で通知しているので、どれも相手の誤り。RFC は
    /// `QPACK_DECOMPRESSION_FAILED` の**接続エラー**を求める (MUST)。
    QpackInvalidReference,
    /// フィールドセクションを解けなかった。途中で尽きた、整数や長さが大きすぎる、
    /// ハフマン符号が壊れている、Base が負。
    ///
    /// こちらは**そのストリームだけ**の誤り (RFC 9204 §7.4: 要求ストリームなら
    /// `QPACK_DECOMPRESSION_FAILED` のストリームエラー)。静的テーブルだけなら
    /// 状態を共有しないので、接続を落とす理由が無い。
    QpackDecompression,
}

/// クレート全体で共有するエラー型。
#[derive(Debug)]
pub enum Error {
    /// 符号化・復号の失敗。
    Codec(CodecError),
    /// HTTP/3 層のプロトコル違反。
    Http3(Http3ErrorCode),
    /// 相手がストリームを打ち切った (受信側なら RESET_STREAM、送信側なら
    /// STOP_SENDING)。
    ///
    /// 符号は WebTransport の応用定義値へ戻してある (draft-ietf-webtrans-http3-16
    /// §4.4)。応用の範囲の外の符号 (`WT_SESSION_GONE` など) は [`None`] — 同節は
    /// それを「符号なしのリセット」として応用へ渡すよう求める (SHOULD)。
    Application(Option<u32>),
    /// 相手が WebTransport に必要な SETTINGS を出さなかった。
    WebTransportUnsupported,
    /// 相手が通知したセッション数の上限に達している。
    WouldExceedSessionLimit,
    /// すでに閉じられたオブジェクトへの操作。
    Closed,
    /// TLS 設定の組み立てに失敗した。
    Tls(rustls::Error),
    /// QUIC の初期暗号スイートが利用できない。
    NoInitialCipherSuite,
    /// 接続の開始に失敗した。
    Connect(quinn::ConnectError),
    /// 接続が失われた、または相手に閉じられた。
    Connection(quinn::ConnectionError),
    /// ストリームへの書き込みに失敗した。
    Write(quinn::WriteError),
    /// ストリームからの読み出しに失敗した。
    Read(quinn::ReadError),
    /// 決まった長さを読み切る前にストリームが尽きた。
    ReadExact(quinn::ReadExactError),
    /// ストリームの読み切りに失敗した。
    ReadToEnd(quinn::ReadToEndError),
    /// すでに閉じたストリームを操作した。
    ClosedStream(quinn::ClosedStream),
    /// 相手が受信を打ち切ったかを待てなかった。
    Stopped(quinn::StoppedError),
    /// データグラムの送出に失敗した。
    Datagram(quinn::SendDatagramError),
    /// ソケットの束縛など、下回りの I/O に失敗した。
    Io(std::io::Error),
}

impl Error {
    /// 接続が正常に閉じられたことによる失敗かを判定する。
    ///
    /// 相手が明示的に閉じた場合と、こちらが閉じた後の操作を区別せずに扱いたい
    /// 場面で使う。
    pub fn is_closed(&self) -> bool {
        matches!(
            self,
            Self::Closed
                | Self::Connection(
                    quinn::ConnectionError::ApplicationClosed(_)
                        | quinn::ConnectionError::LocallyClosed
                )
                | Self::Write(quinn::WriteError::ClosedStream)
        )
    }
}

impl From<CodecError> for Error {
    fn from(error: CodecError) -> Self {
        Self::Codec(error)
    }
}

impl From<Http3ErrorCode> for Error {
    fn from(code: Http3ErrorCode) -> Self {
        Self::Http3(code)
    }
}

impl From<rustls::Error> for Error {
    fn from(error: rustls::Error) -> Self {
        Self::Tls(error)
    }
}

impl From<quinn::ConnectError> for Error {
    fn from(error: quinn::ConnectError) -> Self {
        Self::Connect(error)
    }
}

impl From<quinn::ConnectionError> for Error {
    fn from(error: quinn::ConnectionError) -> Self {
        Self::Connection(error)
    }
}

impl From<quinn::WriteError> for Error {
    fn from(error: quinn::WriteError) -> Self {
        Self::Write(error)
    }
}

impl From<quinn::ReadError> for Error {
    fn from(error: quinn::ReadError) -> Self {
        Self::Read(error)
    }
}

impl From<quinn::ReadExactError> for Error {
    fn from(error: quinn::ReadExactError) -> Self {
        Self::ReadExact(error)
    }
}

impl From<quinn::ClosedStream> for Error {
    fn from(error: quinn::ClosedStream) -> Self {
        Self::ClosedStream(error)
    }
}

impl From<quinn::StoppedError> for Error {
    fn from(error: quinn::StoppedError) -> Self {
        Self::Stopped(error)
    }
}

impl From<quinn::ReadToEndError> for Error {
    fn from(error: quinn::ReadToEndError) -> Self {
        Self::ReadToEnd(error)
    }
}

impl From<quinn::SendDatagramError> for Error {
    fn from(error: quinn::SendDatagramError) -> Self {
        Self::Datagram(error)
    }
}

impl From<std::io::Error> for Error {
    fn from(error: std::io::Error) -> Self {
        Self::Io(error)
    }
}

impl fmt::Display for Error {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Codec(error) => write!(formatter, "codec error: {error:?}"),
            Self::Http3(code) => write!(formatter, "http/3 error {:#x} ({code:?})", code.to_u64()),
            Self::Application(Some(code)) => {
                write!(formatter, "stream aborted with application error {code:#x}")
            }
            Self::Application(None) => {
                formatter.write_str("stream aborted without an application error code")
            }
            Self::WebTransportUnsupported => {
                formatter.write_str("peer did not advertise webtransport support")
            }
            Self::WouldExceedSessionLimit => {
                formatter.write_str("peer's session limit is already reached")
            }
            Self::Closed => formatter.write_str("object is closed"),
            Self::Tls(error) => write!(formatter, "tls configuration error: {error}"),
            Self::NoInitialCipherSuite => {
                formatter.write_str("the initial cipher suite is unavailable")
            }
            Self::Connect(error) => write!(formatter, "connect error: {error}"),
            Self::Connection(error) => write!(formatter, "connection error: {error}"),
            Self::Write(error) => write!(formatter, "stream write error: {error}"),
            Self::Read(error) => write!(formatter, "stream read error: {error}"),
            Self::ReadExact(error) => write!(formatter, "stream read error: {error}"),
            Self::ReadToEnd(error) => write!(formatter, "stream read error: {error}"),
            Self::ClosedStream(error) => write!(formatter, "stream is closed: {error}"),
            Self::Stopped(error) => write!(formatter, "stream stop status unavailable: {error}"),
            Self::Datagram(error) => write!(formatter, "datagram error: {error}"),
            Self::Io(error) => write!(formatter, "io error: {error}"),
        }
    }
}

impl std::error::Error for Error {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Tls(error) => Some(error),
            Self::Connect(error) => Some(error),
            Self::Connection(error) => Some(error),
            Self::Write(error) => Some(error),
            Self::Read(error) => Some(error),
            Self::ReadExact(error) => Some(error),
            Self::ReadToEnd(error) => Some(error),
            Self::ClosedStream(error) => Some(error),
            Self::Stopped(error) => Some(error),
            Self::Datagram(error) => Some(error),
            Self::Io(error) => Some(error),
            _ => None,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn maps_http3_codes_to_their_iana_values() {
        // 0x0108 以降は名前と値の対応を取り違えやすい。レジストリの値で固定する。
        assert_eq!(Http3ErrorCode::NoError.to_u64(), 0x0100);
        assert_eq!(Http3ErrorCode::IdError.to_u64(), 0x0108);
        assert_eq!(Http3ErrorCode::SettingsError.to_u64(), 0x0109);
        assert_eq!(Http3ErrorCode::MissingSettings.to_u64(), 0x010a);
        assert_eq!(Http3ErrorCode::MessageError.to_u64(), 0x010e);
        assert_eq!(Http3ErrorCode::ConnectError.to_u64(), 0x010f);
        assert_eq!(Http3ErrorCode::VersionFallback.to_u64(), 0x0110);
        // RFC 9204 §6: "QPACK_ENCODER_STREAM_ERROR (0x0201)"。0x0200 は
        // QPACK_DECOMPRESSION_FAILED、0x0202 は QPACK_DECODER_STREAM_ERROR で、
        // ここも 1 つずれやすい。
        assert_eq!(Http3ErrorCode::QpackDecompressionFailed.to_u64(), 0x0200);
        assert_eq!(Http3ErrorCode::QpackEncoderStreamError.to_u64(), 0x0201);
        assert_eq!(Http3ErrorCode::QpackDecoderStreamError.to_u64(), 0x0202);
        // draft-ietf-webtrans-http3-16 §9.5: "Name: WT_ALPN_ERROR" "Value: 0x0817b3dd"。
        assert_eq!(Http3ErrorCode::AlpnError.to_u64(), 0x0817_b3dd);
        // 同 §9.5: "Name: WT_FLOW_CONTROL_ERROR" "Value: 0x045d4487"。
        assert_eq!(Http3ErrorCode::FlowControlError.to_u64(), 0x045d_4487);
    }

    #[test]
    fn assigns_a_distinct_value_to_every_code() {
        let codes = [
            Http3ErrorCode::DatagramError,
            Http3ErrorCode::NoError,
            Http3ErrorCode::GeneralProtocolError,
            Http3ErrorCode::InternalError,
            Http3ErrorCode::StreamCreationError,
            Http3ErrorCode::ClosedCriticalStream,
            Http3ErrorCode::FrameUnexpected,
            Http3ErrorCode::FrameError,
            Http3ErrorCode::ExcessiveLoad,
            Http3ErrorCode::IdError,
            Http3ErrorCode::SettingsError,
            Http3ErrorCode::MissingSettings,
            Http3ErrorCode::RequestRejected,
            Http3ErrorCode::RequestCancelled,
            Http3ErrorCode::RequestIncomplete,
            Http3ErrorCode::MessageError,
            Http3ErrorCode::ConnectError,
            Http3ErrorCode::VersionFallback,
            Http3ErrorCode::QpackDecompressionFailed,
            Http3ErrorCode::QpackEncoderStreamError,
            Http3ErrorCode::QpackDecoderStreamError,
            Http3ErrorCode::AlpnError,
            Http3ErrorCode::FlowControlError,
        ];
        let mut values: Vec<u64> = codes.iter().map(|code| code.to_u64()).collect();
        values.sort_unstable();
        let count = values.len();
        values.dedup();
        assert_eq!(values.len(), count);
    }

    #[test]
    fn exposes_the_underlying_error_as_a_source() {
        use std::error::Error as _;
        let error = Error::Connection(quinn::ConnectionError::LocallyClosed);
        assert!(error.source().is_some());

        let codec = Error::Codec(CodecError::UnexpectedEnd);
        assert!(codec.source().is_none());
    }

    #[test]
    fn recognises_the_ways_a_connection_ends_normally() {
        assert!(Error::Closed.is_closed());
        assert!(Error::Connection(quinn::ConnectionError::LocallyClosed).is_closed());
        assert!(Error::Write(quinn::WriteError::ClosedStream).is_closed());
        assert!(!Error::Codec(CodecError::UnexpectedEnd).is_closed());
        assert!(!Error::Connection(quinn::ConnectionError::TimedOut).is_closed());
    }

    #[test]
    fn keeps_the_message_readable_for_each_variant() {
        let rendered = format!("{}", Error::WebTransportUnsupported);
        assert!(rendered.contains("webtransport"));
        assert!(format!("{}", Error::Http3(Http3ErrorCode::SettingsError)).contains("0x109"));
    }
}

//! ドメインのエラー表現。
//!
//! すべて `Copy` で保持コストが小さい。ヒープ確保を伴う `Box<dyn Error>` は使わない。

use core::fmt;

/// クレート共通の [`core::result::Result`] エイリアス。
pub type Result<T> = core::result::Result<T, Error>;

/// QUIC トランスポートエラーコード (RFC 9000 §20.1)。
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum TransportErrorCode {
    /// 0x00 正常終了。
    NoError,
    /// 0x01 実装内部の障害。
    InternalError,
    /// 0x02 接続の受け入れ拒否。
    ConnectionRefused,
    /// 0x03 フロー制御の上限超過。
    FlowControlError,
    /// 0x04 ストリーム数の上限超過。
    StreamLimitError,
    /// 0x05 終了済みストリームへの操作。
    StreamStateError,
    /// 0x06 最終サイズと矛盾する受信。
    FinalSizeError,
    /// 0x07 フレームの符号化違反。
    FrameEncodingError,
    /// 0x08 トランスポートパラメータの違反。
    TransportParameterError,
    /// 0x09 コネクション ID の上限超過。
    ConnectionIdLimitError,
    /// 0x0a プロトコル違反全般。
    ProtocolViolation,
    /// 0x0b 無効なトークン。
    InvalidToken,
    /// 0x0c アプリケーション層由来の終了。
    ApplicationError,
    /// 0x0d 暗号バッファの上限超過。
    CryptoBufferExceeded,
    /// 0x0e 鍵更新の失敗。
    KeyUpdateError,
    /// 0x0f AEAD 限界到達。
    AeadLimitReached,
    /// 0x10 経路の探索に失敗。
    NoViablePath,
    /// 0x0100-0x01ff TLS アラートを載せたコード。
    CryptoError(u8),
}

impl TransportErrorCode {
    /// ワイヤ上の 62 ビット整数値へ変換する。
    pub const fn to_u64(self) -> u64 {
        match self {
            Self::NoError => 0x00,
            Self::InternalError => 0x01,
            Self::ConnectionRefused => 0x02,
            Self::FlowControlError => 0x03,
            Self::StreamLimitError => 0x04,
            Self::StreamStateError => 0x05,
            Self::FinalSizeError => 0x06,
            Self::FrameEncodingError => 0x07,
            Self::TransportParameterError => 0x08,
            Self::ConnectionIdLimitError => 0x09,
            Self::ProtocolViolation => 0x0a,
            Self::InvalidToken => 0x0b,
            Self::ApplicationError => 0x0c,
            Self::CryptoBufferExceeded => 0x0d,
            Self::KeyUpdateError => 0x0e,
            Self::AeadLimitReached => 0x0f,
            Self::NoViablePath => 0x10,
            Self::CryptoError(alert) => 0x0100 | alert as u64,
        }
    }

    /// ワイヤ上の整数値から復元する。未知のコードは [`None`]。
    pub const fn from_u64(code: u64) -> Option<Self> {
        let known = match code {
            0x00 => Self::NoError,
            0x01 => Self::InternalError,
            0x02 => Self::ConnectionRefused,
            0x03 => Self::FlowControlError,
            0x04 => Self::StreamLimitError,
            0x05 => Self::StreamStateError,
            0x06 => Self::FinalSizeError,
            0x07 => Self::FrameEncodingError,
            0x08 => Self::TransportParameterError,
            0x09 => Self::ConnectionIdLimitError,
            0x0a => Self::ProtocolViolation,
            0x0b => Self::InvalidToken,
            0x0c => Self::ApplicationError,
            0x0d => Self::CryptoBufferExceeded,
            0x0e => Self::KeyUpdateError,
            0x0f => Self::AeadLimitReached,
            0x10 => Self::NoViablePath,
            0x0100..=0x01ff => Self::CryptoError((code & 0xff) as u8),
            _ => return None,
        };
        Some(known)
    }
}

/// HTTP/3 エラーコード (RFC 9114 §8.1) のうち本実装が送出するもの。
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Http3ErrorCode {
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
    /// 0x0108 SETTINGS の内容が不正。
    SettingsError,
    /// 0x010a メッセージが不正。
    MessageError,
    /// 0x010b CONNECT 先への接続に失敗。
    ConnectError,
}

impl Http3ErrorCode {
    /// ワイヤ上の 62 ビット整数値へ変換する。
    pub const fn to_u64(self) -> u64 {
        match self {
            Self::NoError => 0x0100,
            Self::GeneralProtocolError => 0x0101,
            Self::InternalError => 0x0102,
            Self::StreamCreationError => 0x0103,
            Self::ClosedCriticalStream => 0x0104,
            Self::FrameUnexpected => 0x0105,
            Self::FrameError => 0x0106,
            Self::ExcessiveLoad => 0x0107,
            Self::SettingsError => 0x0108,
            Self::MessageError => 0x010a,
            Self::ConnectError => 0x010b,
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
    /// 未知の型 ID を受け取った。
    UnknownType(u64),
    /// ハフマン符号化された文字列を受け取ったが、本実装は復号に対応していない。
    UnsupportedHuffman,
}

/// 暗号処理で起きうる失敗。
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum CryptoError {
    /// AEAD の認証タグが一致しない。
    AuthenticationFailed,
    /// 鍵・ノンス・タグの長さが不正。
    InvalidKeyMaterial,
    /// 鍵共有の結果がゼロ (低次数点)。
    DegenerateSharedSecret,
    /// 単一の鍵で保護できる上限に達した (RFC 9001 §6.6)。
    ConfidentialityLimitReached,
    /// 復号失敗の許容回数を超えた (RFC 9001 §6.6)。
    IntegrityLimitReached,
}

/// クレート全体で共有するエラー型。
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Error {
    /// 符号化・復号の失敗。
    Codec(CodecError),
    /// 暗号処理の失敗。
    Crypto(CryptoError),
    /// QUIC トランスポート層のプロトコル違反。
    Transport(TransportErrorCode),
    /// HTTP/3 層のプロトコル違反。
    Http3(Http3ErrorCode),
    /// アプリケーション定義のコードによる終了。
    Application(u64),
    /// 相手からの応答が時間内に得られなかった。
    TimedOut,
    /// すでに閉じられたオブジェクトへの操作。
    Closed,
    /// フロー制御・ストリーム数の上限により今は実行できない。
    WouldBlock,
    /// ソケット I/O の失敗。詳細は種別のみ保持する。
    Io(std::io::ErrorKind),
}

impl Error {
    /// このエラーを一時的なものとして再試行してよいか判定する。
    pub const fn is_transient(self) -> bool {
        matches!(self, Self::WouldBlock | Self::Io(std::io::ErrorKind::WouldBlock))
    }
}

impl From<CodecError> for Error {
    fn from(error: CodecError) -> Self {
        Self::Codec(error)
    }
}

impl From<CryptoError> for Error {
    fn from(error: CryptoError) -> Self {
        Self::Crypto(error)
    }
}

impl From<TransportErrorCode> for Error {
    fn from(code: TransportErrorCode) -> Self {
        Self::Transport(code)
    }
}

impl From<Http3ErrorCode> for Error {
    fn from(code: Http3ErrorCode) -> Self {
        Self::Http3(code)
    }
}

impl From<std::io::Error> for Error {
    fn from(error: std::io::Error) -> Self {
        Self::Io(error.kind())
    }
}

impl fmt::Display for Error {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Codec(error) => write!(formatter, "codec error: {error:?}"),
            Self::Crypto(error) => write!(formatter, "crypto error: {error:?}"),
            Self::Transport(code) => {
                write!(formatter, "quic transport error {:#x} ({code:?})", code.to_u64())
            }
            Self::Http3(code) => write!(formatter, "http/3 error {:#x} ({code:?})", code.to_u64()),
            Self::Application(code) => write!(formatter, "application error {code:#x}"),
            Self::TimedOut => formatter.write_str("operation timed out"),
            Self::Closed => formatter.write_str("object is closed"),
            Self::WouldBlock => formatter.write_str("operation would block"),
            Self::Io(kind) => write!(formatter, "io error: {kind}"),
        }
    }
}

impl std::error::Error for Error {}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn maps_transport_codes_round_trip() {
        for code in 0x00..=0x10u64 {
            let parsed = TransportErrorCode::from_u64(code).expect("known code");
            assert_eq!(parsed.to_u64(), code);
        }
    }

    #[test]
    fn maps_crypto_alert_into_reserved_range() {
        let code = TransportErrorCode::CryptoError(0x2f);
        assert_eq!(code.to_u64(), 0x012f);
        assert_eq!(TransportErrorCode::from_u64(0x012f), Some(code));
    }

    #[test]
    fn rejects_unassigned_transport_codes() {
        assert_eq!(TransportErrorCode::from_u64(0x11), None);
        assert_eq!(TransportErrorCode::from_u64(0x0200), None);
    }
}

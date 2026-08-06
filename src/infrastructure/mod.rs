//! インフラストラクチャ層。
//!
//! 外の世界の決まりごと (ワイヤフォーマット) と、外部クレートとの境界を扱う。
//!
//! QUIC・TLS・証明書検証は quinn と rustls に委ねている。ここにあるのはその上に
//! 積む HTTP/3 と WebTransport の層だけ。

pub mod codecs;
pub mod http3;
pub mod transports;

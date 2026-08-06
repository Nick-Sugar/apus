//! quinn と rustls との境界。
//!
//! TLS 設定の組み立てと QUIC 接続の確立をここに閉じ込める。上位レイヤは
//! [`quinn::Connection`] だけを見ればよく、rustls の型は表に出ない。

pub mod connections;

pub use connections::{
    ALPN_H3, ClientTransport, build_client_config, build_client_config_with_transport,
    build_tls_config, build_transport_config, load_default_roots,
};

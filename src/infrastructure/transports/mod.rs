//! quinn と rustls との境界。
//!
//! TLS 設定の組み立てと QUIC 接続の確立をここに閉じ込める。上位レイヤは
//! [`quinn::Connection`] だけを見ればよく、rustls の型は表に出ない。

pub mod connections;

pub use connections::{
    ALPN_H3, ClientTransport, DEFAULT_IDLE_TIMEOUT, DEFAULT_KEEP_ALIVE, ServerTransport,
    build_client_config, build_client_config_with_transport, build_server_config,
    build_server_config_with_transport, build_server_tls_config, build_tls_config,
    build_transport_config, load_default_roots,
};
pub use connections::{DEFAULT_MAX_BIDI_STREAMS, DEFAULT_MAX_UNI_STREAMS};
// 受信側の確保量を決める窓。1 接続が握れる最悪値はこの 2 つと本数で決まる。
pub use connections::{DEFAULT_RECEIVE_WINDOW, DEFAULT_STREAM_RECEIVE_WINDOW};

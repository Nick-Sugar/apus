//! ワイヤフォーマットのコーデック。
//!
//! QUIC のパケットとフレームは quinn が扱うため、ここに残るのはその上の層だけ。
//! HTTP/3 のフレーム、QPACK、Capsule Protocol、そしてそれらが共有する可変長整数。
//!
//! 復号はゼロコピー。フレームやカプセルは入力バッファを借用し、内部でアロケートしない。

pub mod buffers;
pub mod capsules;
pub mod http3_frames;
pub mod huffman_codes;
pub mod qpack;
pub mod structured_fields;
pub mod var_ints;

pub use buffers::{Reader, Writer};
pub use var_ints::{decode_var_int, encode_var_int};

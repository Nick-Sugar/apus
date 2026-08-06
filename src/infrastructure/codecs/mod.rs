//! ワイヤフォーマットのコーデック。
//!
//! 復号はゼロコピー。フレームやヘッダは入力バッファを借用し、内部でアロケートしない。
//! 符号化は呼び出し側が用意したバッファへ直接書き込む。

pub mod buffers;
pub mod capsules;
pub mod frames;
pub mod http3_frames;
pub mod packets;
pub mod qpack;
pub mod transport_parameters;
pub mod var_ints;

pub use buffers::{Reader, Writer};
pub use var_ints::{decode_var_int, encode_var_int};

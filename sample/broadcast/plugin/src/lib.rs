//! OBS Studio の映像と音声を、apus で WebTransport の中継へ送るプラグイン。
//!
//! - [`publishers`]: 中継へ繋いで送る。OBS を知らないので単体で試験できる。
//! - `outputs`: libobs との境目。`unsafe` はここと `obs` だけに置く。

// 試験の実行ファイルには libobs が無いので、繋ぐ部分は外す。
#[cfg(not(test))]
mod obs;
#[cfg(not(test))]
mod outputs;
#[cfg_attr(test, allow(dead_code))]
mod publishers;

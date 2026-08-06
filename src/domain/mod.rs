//! ドメイン層。
//!
//! プロトコルの「意味」だけを表現する。I/O・時計・乱数・アロケータには一切触れない。
//! 上位レイヤから見て常に同期的かつ決定的に振る舞うため、単体テストが容易になる。

pub mod entities;
pub mod errors;
pub mod services;
pub mod values;

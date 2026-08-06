//! ユースケース。
//!
//! 1 モジュール 1 ユースケース。各関数は「入力を受け取り、ドメインを更新し、送出すべき
//! バイト列を書き出す」までを担当し、実際の送受信は presentation 層に委ねる。この分離に
//! より、ソケットを開かずに全ユースケースを単体テストできる。

pub mod accept_sessions;
pub mod open_sessions;
pub mod receive_datagrams;
pub mod send_datagrams;

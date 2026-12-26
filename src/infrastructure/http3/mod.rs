//! quinn のストリーム上で HTTP/3 を駆動する。
//!
//! [`codecs::http3_frames`] がバイト列の形を決めるのに対し、こちらは実際に
//! quinn のストリームへ読み書きする非同期の手続きを持つ。
//!
//! [`codecs::http3_frames`]: crate::infrastructure::codecs::http3_frames

pub mod connect_requests;
pub mod control_streams;
pub mod dispatchers;
pub mod readers;
pub mod writers;

pub use connect_requests::{
    ConnectRequest, ConnectResponse, read_connect_request, send_connect_request, write_connect_response,
};
pub use control_streams::{open_control_stream, read_peer_settings};
pub use dispatchers::{Dispatcher, SessionInboxReader, drive};
pub use readers::{read_frame, read_frame_body, read_frame_within, read_var_int};
pub use writers::write_all_within_deadline;

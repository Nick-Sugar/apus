//! `std::net::UdpSocket` による [`DatagramSocket`] の実装。
//!
//! 本クレートが OS と直接やり取りする唯一の場所。ここを差し替えれば `io_uring` や
//! 非同期ランタイムにも載せられる。

use crate::application::ports::sockets::DatagramSocket;
use crate::domain::errors::Result;
use core::time::Duration;
use std::net::{SocketAddr, UdpSocket};

/// UDP ソケット。
#[derive(Debug)]
pub struct UdpDatagramSocket {
    socket: UdpSocket,
}

impl UdpDatagramSocket {
    /// 指定アドレスにバインドする。
    pub fn bind(address: SocketAddr) -> Result<Self> {
        Ok(Self { socket: UdpSocket::bind(address)? })
    }

    /// 相手アドレスへ接続済みのソケットとしてバインドする。
    ///
    /// 接続済みソケットは相手からのデータグラムだけを受け取るため、経路検証の前段として
    /// 有効。バインドアドレスは相手のアドレスファミリに合わせて自動で選ぶ。
    pub fn connect(peer: SocketAddr) -> Result<Self> {
        let local: SocketAddr = if peer.is_ipv4() {
            "0.0.0.0:0".parse().expect("valid literal")
        } else {
            "[::]:0".parse().expect("valid literal")
        };
        let socket = UdpSocket::bind(local)?;
        socket.connect(peer)?;
        Ok(Self { socket })
    }

    /// 内側の `UdpSocket` を借用する。
    pub const fn peek_socket(&self) -> &UdpSocket {
        &self.socket
    }
}

impl DatagramSocket for UdpDatagramSocket {
    fn send_to(&self, payload: &[u8], destination: SocketAddr) -> Result<usize> {
        Ok(self.socket.send_to(payload, destination)?)
    }

    fn receive_from(&self, destination: &mut [u8]) -> Result<(usize, SocketAddr)> {
        Ok(self.socket.recv_from(destination)?)
    }

    fn set_read_timeout(&self, timeout: Option<Duration>) -> Result<()> {
        self.socket.set_read_timeout(timeout)?;
        Ok(())
    }

    fn read_local_address(&self) -> Result<SocketAddr> {
        Ok(self.socket.local_addr()?)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::domain::errors::Error;

    fn loopback_port_zero() -> SocketAddr {
        "127.0.0.1:0".parse().expect("valid literal")
    }

    #[test]
    fn reports_the_bound_address() {
        let socket = UdpDatagramSocket::bind(loopback_port_zero()).expect("bind succeeds");
        let address = socket.read_local_address().expect("bound");
        assert_eq!(address.ip().to_string(), "127.0.0.1");
        assert_ne!(address.port(), 0);
    }

    #[test]
    fn delivers_a_datagram_between_two_sockets() {
        let receiver = UdpDatagramSocket::bind(loopback_port_zero()).expect("bind succeeds");
        let sender = UdpDatagramSocket::bind(loopback_port_zero()).expect("bind succeeds");
        let destination = receiver.read_local_address().expect("bound");

        let payload = b"quic initial";
        assert_eq!(sender.send_to(payload, destination).expect("sent"), payload.len());

        let mut buffer = [0u8; 64];
        let (len, source) = receiver.receive_from(&mut buffer).expect("received");
        assert_eq!(&buffer[..len], payload);
        assert_eq!(source, sender.read_local_address().expect("bound"));
    }

    #[test]
    fn times_out_when_nothing_arrives() {
        let socket = UdpDatagramSocket::bind(loopback_port_zero()).expect("bind succeeds");
        socket.set_read_timeout(Some(Duration::from_millis(20))).expect("supported");

        let mut buffer = [0u8; 16];
        let error = socket.receive_from(&mut buffer).expect_err("nothing was sent");
        // プラットフォームによって WouldBlock か TimedOut のどちらかになる。
        assert!(matches!(
            error,
            Error::Io(std::io::ErrorKind::WouldBlock) | Error::Io(std::io::ErrorKind::TimedOut)
        ));
    }
}

//! Building blocks for the TCP packet stack. This module is not wired into the interceptor.

use std::{io, net::SocketAddrV4, time::Duration};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::TcpStream,
    time::timeout,
};

/// Establish an unauthenticated SOCKS5 CONNECT to an IPv4 destination.
/// The timeout applies to the entire connection and handshake.
pub async fn socks5_connect(
    proxy: SocketAddrV4,
    destination: SocketAddrV4,
    deadline: Duration,
) -> io::Result<TcpStream> {
    timeout(deadline, async {
        let mut stream = TcpStream::connect(proxy).await?;
        stream.write_all(&[5, 1, 0]).await?;
        let mut method = [0; 2];
        stream.read_exact(&mut method).await?;
        if method != [5, 0] {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "SOCKS5 authentication rejected",
            ));
        }
        let ip = destination.ip().octets();
        let port = destination.port().to_be_bytes();
        stream
            .write_all(&[5, 1, 0, 1, ip[0], ip[1], ip[2], ip[3], port[0], port[1]])
            .await?;
        let mut reply = [0; 4];
        stream.read_exact(&mut reply).await?;
        if reply[0] != 5 || reply[2] != 0 {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "invalid SOCKS5 CONNECT reply",
            ));
        }
        if reply[1] != 0 {
            return Err(io::Error::new(
                io::ErrorKind::ConnectionRefused,
                format!("SOCKS5 CONNECT failed with reply code 0x{:02x}", reply[1]),
            ));
        }
        let address_len = match reply[3] {
            1 => 4,
            4 => 16,
            3 => stream.read_u8().await? as usize,
            _ => {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "invalid SOCKS5 address type",
                ));
            }
        };
        let mut address = vec![0; address_len + 2];
        stream.read_exact(&mut address).await?;
        Ok(stream)
    })
    .await
    .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "SOCKS5 handshake timed out"))?
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::net::TcpListener;

    #[tokio::test]
    async fn mock_socks_connect_and_exchange() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let proxy = match listener.local_addr().unwrap() {
            std::net::SocketAddr::V4(v) => v,
            _ => unreachable!(),
        };
        let server = tokio::spawn(async move {
            let (mut client, _) = listener.accept().await.unwrap();
            let mut greeting = [0; 3];
            client.read_exact(&mut greeting).await.unwrap();
            assert_eq!(greeting, [5, 1, 0]);
            client.write_all(&[5, 0]).await.unwrap();
            let mut request = [0; 10];
            client.read_exact(&mut request).await.unwrap();
            assert_eq!(request, [5, 1, 0, 1, 1, 2, 3, 4, 0, 80]);
            client
                .write_all(&[5, 0, 0, 1, 127, 0, 0, 1, 0, 1])
                .await
                .unwrap();
            let mut data = [0; 4];
            client.read_exact(&mut data).await.unwrap();
            client.write_all(&data).await.unwrap();
        });
        let mut stream =
            socks5_connect(proxy, "1.2.3.4:80".parse().unwrap(), Duration::from_secs(5))
                .await
                .unwrap();
        stream.write_all(b"test").await.unwrap();
        let mut data = [0; 4];
        stream.read_exact(&mut data).await.unwrap();
        assert_eq!(&data, b"test");
        server.await.unwrap();
    }
}

//! IPv4 UDP forwarding through endpoint-independent SOCKS5 associations.

use std::{collections::HashMap, io, net::{Ipv4Addr, SocketAddrV4}, sync::{Arc, Mutex}, time::Duration};
use tokio::{io::{AsyncReadExt, AsyncWriteExt}, net::{TcpStream, UdpSocket}, sync::mpsc, task::{JoinHandle, JoinSet}, time::{timeout, Instant}};
use crate::stack::{EthernetFrame, FrameMeta};

const IDLE: Duration = Duration::from_secs(90);
static LAST_OVERSIZED_WARNING: Mutex<Option<std::time::Instant>> = Mutex::new(None);
const HANDSHAKE: Duration = Duration::from_secs(10);

pub struct InboundUdpPacket {
    /// IPv4 packet without its Ethernet header.
    pub frame: Vec<u8>,
    pub meta: FrameMeta,
    pub pid: u32,
    pub exe_name: String,
    pub socks_port: Option<u16>,
}

#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq)]
struct SessionKey { adapter: usize, source: SocketAddrV4, socks_port: u16 }

struct Datagram { destination: SocketAddrV4, payload: Vec<u8>, meta: FrameMeta }

fn parse_packet(packet: &InboundUdpPacket, socks_port: u16) -> Option<(SessionKey, Datagram)> {
    let parsed = etherparse::SlicedPacket::from_ip(&packet.frame).ok()?;
    let ip = match parsed.net? { etherparse::NetSlice::Ipv4(ip) => ip, _ => return None };
    if ip.header().more_fragments() || ip.header().fragments_offset().value() != 0 { return None; }
    let udp = match parsed.transport? { etherparse::TransportSlice::Udp(udp) => udp, _ => return None };
    let source = SocketAddrV4::new(ip.header().source().into(), udp.source_port());
    let destination = SocketAddrV4::new(ip.header().destination().into(), udp.destination_port());
    Some((SessionKey { adapter: packet.meta.adapter_idx, source, socks_port }, Datagram { destination, payload: udp.payload().to_vec(), meta: packet.meta }))
}

fn reply_frame(source: SocketAddrV4, destination: SocketAddrV4, payload: &[u8], meta: FrameMeta) -> Option<EthernetFrame> {
    if payload.len() > 1472 {
        if let Ok(mut last) = LAST_OVERSIZED_WARNING.lock() {
            let now = std::time::Instant::now();
            if last.is_none_or(|previous| now.duration_since(previous) >= Duration::from_secs(10)) {
                tracing::warn!(size = payload.len(), "dropping oversized UDP reply");
                *last = Some(now);
            }
        }
        return None;
    }
    let mut bytes = Vec::with_capacity(42 + payload.len());
    bytes.extend_from_slice(&meta.source_mac);
    bytes.extend_from_slice(&meta.destination_mac);
    bytes.extend_from_slice(&[8, 0]);
    etherparse::PacketBuilder::ipv4(source.ip().octets(), destination.ip().octets(), 64)
        .udp(source.port(), destination.port()).write(&mut bytes, payload).ok()?;
    Some(EthernetFrame { adapter_idx: meta.adapter_idx, bytes })
}

fn encode_datagram(destination: SocketAddrV4, payload: &[u8]) -> Option<Vec<u8>> {
    // The SOCKS header shares the outer UDP datagram's maximum payload.
    if payload.len() > 65507 - 10 { return None; }
    let mut bytes = Vec::with_capacity(10 + payload.len());
    bytes.extend_from_slice(&[0, 0, 0, 1]);
    bytes.extend_from_slice(&destination.ip().octets());
    bytes.extend_from_slice(&destination.port().to_be_bytes());
    bytes.extend_from_slice(payload);
    Some(bytes)
}

fn decode_datagram(bytes: &[u8]) -> Option<(SocketAddrV4, &[u8])> {
    if bytes.len() < 10 || bytes[..4] != [0, 0, 0, 1] { return None; }
    let source = SocketAddrV4::new(Ipv4Addr::new(bytes[4], bytes[5], bytes[6], bytes[7]), u16::from_be_bytes([bytes[8], bytes[9]]));
    Some((source, &bytes[10..]))
}

/// Establish an IPv4 UDP association. The returned TCP stream must remain open.
pub async fn socks5_udp_associate(proxy: SocketAddrV4, deadline: Duration) -> io::Result<(TcpStream, UdpSocket)> {
    timeout(deadline, async {
        let socket = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).await?;
        let mut stream = TcpStream::connect(proxy).await?;
        stream.write_all(&[5, 1, 0]).await?;
        let mut method = [0; 2];
        stream.read_exact(&mut method).await?;
        if method != [5, 0] { return Err(io::Error::new(io::ErrorKind::InvalidData, "SOCKS5 authentication rejected")); }
        stream.write_all(&[5, 3, 0, 1, 0, 0, 0, 0, 0, 0]).await?;
        let mut header = [0; 4];
        stream.read_exact(&mut header).await?;
        if header[0] != 5 || header[2] != 0 { return Err(io::Error::new(io::ErrorKind::InvalidData, "invalid SOCKS5 UDP reply")); }
        if header[1] != 0 { return Err(io::Error::new(io::ErrorKind::ConnectionRefused, format!("SOCKS5 UDP ASSOCIATE failed: {}", header[1]))); }
        if header[3] != 1 { return Err(io::Error::new(io::ErrorKind::InvalidData, "SOCKS5 relay is not IPv4")); }
        let mut addr = [0; 6];
        stream.read_exact(&mut addr).await?;
        let ip = Ipv4Addr::new(addr[0], addr[1], addr[2], addr[3]);
        let ip = if ip.is_unspecified() { Ipv4Addr::LOCALHOST } else { ip };
        let relay = SocketAddrV4::new(ip, u16::from_be_bytes([addr[4], addr[5]]));
        if relay.port() == 0 { return Err(io::Error::new(io::ErrorKind::InvalidData, "SOCKS5 relay port is zero")); }
        socket.connect(relay).await?;
        Ok((stream, socket))
    }).await.map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "SOCKS5 UDP handshake timed out"))?
}

async fn session(key: SessionKey, mut input: mpsc::Receiver<Datagram>, proxy: SocketAddrV4, output: Arc<dyn Fn(EthernetFrame) + Send + Sync>) {
    let Ok((mut control, socket)) = socks5_udp_associate(proxy, HANDSHAKE).await else { return; };
    let mut buffer = vec![0; 65535];
    let mut control_buffer = [0; 1];
    let mut meta = None;
    let idle = tokio::time::sleep_until(Instant::now() + IDLE);
    tokio::pin!(idle);
    loop {
        tokio::select! {
            _ = &mut idle => break,
            _ = control.read(&mut control_buffer) => break,
            item = input.recv() => {
                let Some(item) = item else { break; };
                let Some(bytes) = encode_datagram(item.destination, &item.payload) else { continue; };
                if socket.send(&bytes).await.is_err() { break; }
                meta = Some(item.meta);
                idle.as_mut().reset(Instant::now() + IDLE);
            }
            result = socket.recv(&mut buffer) => {
                let Ok(n) = result else { break; };
                let (Some(meta), Some((source, payload))) = (meta, decode_datagram(&buffer[..n])) else { continue; };
                if let Some(frame) = reply_frame(source, key.source, payload, meta) {
                    output(frame);
                    idle.as_mut().reset(Instant::now() + IDLE);
                }
            }
        }
    }
}

/// Owns the association manager. Dropping or stopping it aborts all sessions.
pub struct UdpProxyRuntime { sender: mpsc::Sender<InboundUdpPacket>, task: Option<JoinHandle<()>> }

impl UdpProxyRuntime {
    pub fn start(handle: tokio::runtime::Handle, socks_port: Arc<dyn Fn() -> Option<u16> + Send + Sync>, output: Arc<dyn Fn(EthernetFrame) + Send + Sync>, on_session: Arc<dyn Fn(u32, &str, SocketAddrV4) + Send + Sync>) -> Self {
        let (sender, mut receiver) = mpsc::channel::<InboundUdpPacket>(4096);
        let task = handle.spawn(async move {
            let mut sessions: HashMap<SessionKey, mpsc::Sender<Datagram>> = HashMap::new();
            let mut tasks = JoinSet::new();
            let mut generation = 0u64;
            let mut generations = HashMap::new();
            loop {
                tokio::select! {
                    result = tasks.join_next(), if !tasks.is_empty() => {
                        if let Some(Ok((key, id))) = result {
                            if generations.get(&key) == Some(&id) { sessions.remove(&key); generations.remove(&key); }
                        }
                    }
                    packet = receiver.recv() => {
                        let Some(packet) = packet else { break; };
                        let Some(port) = packet.socks_port.or_else(|| socks_port()) else { continue; };
                        let Some((key, datagram)) = parse_packet(&packet, port) else { continue; };
                        if sessions.get(&key).is_some_and(|s| s.is_closed()) { sessions.remove(&key); }
                        if !sessions.contains_key(&key) {
                            let (tx, rx) = mpsc::channel(128);
                            on_session(packet.pid, &packet.exe_name, datagram.destination);
                            sessions.insert(key, tx);
                            let output = Arc::clone(&output);
                            generation = generation.wrapping_add(1);
                            let id = generation;
                            generations.insert(key, id);
                            tasks.spawn(async move { session(key, rx, SocketAddrV4::new(Ipv4Addr::LOCALHOST, port), output).await; (key, id) });
                        }
                        if let Some(tx) = sessions.get(&key) { let _ = tx.try_send(datagram); }
                    }
                }
            }
        });
        Self { sender, task: Some(task) }
    }
    pub fn sender(&self) -> mpsc::Sender<InboundUdpPacket> { self.sender.clone() }
    pub fn stop(&mut self) { if let Some(task) = self.task.take() { task.abort(); } }
}
impl Drop for UdpProxyRuntime { fn drop(&mut self) { self.stop(); } }

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::net::TcpListener;
    use std::net::SocketAddr;

    #[test]
    fn frames_and_socks_datagrams() {
        let meta = FrameMeta { adapter_idx: 3, source_mac: [1; 6], destination_mac: [2; 6] };
        let src = "198.51.100.1:53".parse().unwrap();
        let dst = "192.0.2.1:1234".parse().unwrap();
        let encoded = encode_datagram(src, b"abc").unwrap();
        assert_eq!(decode_datagram(&encoded), Some((src, &b"abc"[..])));
        let mut fragmented = encoded.clone(); fragmented[2] = 1;
        assert!(decode_datagram(&fragmented).is_none());
        assert!(reply_frame(src, dst, &vec![0; 1472], meta).is_some());
        assert!(reply_frame(src, dst, &vec![0; 1473], meta).is_none());
        let frame = reply_frame(src, dst, b"abc", meta).unwrap();
        assert_eq!(&frame.bytes[..14], &[1,1,1,1,1,1,2,2,2,2,2,2,8,0]);
        let p = etherparse::SlicedPacket::from_ip(&frame.bytes[14..]).unwrap();
        let ip = match p.net.unwrap() { etherparse::NetSlice::Ipv4(ip) => ip, _ => panic!() };
        let udp = match p.transport.unwrap() { etherparse::TransportSlice::Udp(udp) => udp, _ => panic!() };
        assert_eq!(ip.header().to_header().calc_header_checksum(), ip.header().header_checksum());
        assert_eq!(udp.to_header().calc_checksum_ipv4(&ip.header().to_header(), udp.payload()).unwrap(), udp.checksum());
        assert_eq!(udp.payload(), b"abc");
    }

    #[test]
    fn session_keys_isolate_selected_ports() {
        let meta = FrameMeta { adapter_idx: 9, source_mac: [1; 6], destination_mac: [2; 6] };
        let mut frame = Vec::new();
        etherparse::PacketBuilder::ipv4([192, 0, 2, 10], [198, 51, 100, 1], 64)
            .udp(40000, 123).write(&mut frame, b"test").unwrap();
        let packet = InboundUdpPacket { frame, meta, pid: 42, exe_name: "example.exe".into(), socks_port: None };
        let (first, _) = parse_packet(&packet, 1080).unwrap();
        let (second, _) = parse_packet(&packet, 1081).unwrap();
        assert_ne!(first, second);
        assert_eq!(first, parse_packet(&packet, 1080).unwrap().0);
    }

    #[tokio::test]
    async fn runtime_reuses_session_and_closes_on_stop() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let relay = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let relay_port = relay.local_addr().unwrap().port();
        let (closed_tx, closed_rx) = tokio::sync::oneshot::channel();
        let server = tokio::spawn(async move {
            let (mut stream, _) = listener.accept().await.unwrap();
            let mut greeting = [0; 3];
            stream.read_exact(&mut greeting).await.unwrap();
            assert_eq!(greeting, [5, 1, 0]);
            stream.write_all(&[5, 0]).await.unwrap();
            let mut request = [0; 10];
            stream.read_exact(&mut request).await.unwrap();
            assert_eq!(request, [5, 3, 0, 1, 0, 0, 0, 0, 0, 0]);
            let [hi, lo] = relay_port.to_be_bytes();
            stream.write_all(&[5, 0, 0, 1, 0, 0, 0, 0, hi, lo]).await.unwrap();
            let mut buffer = [0; 1024];
            let mut first_peer = None;
            for _ in 0..2 {
                let (n, peer) = relay.recv_from(&mut buffer).await.unwrap();
                if let Some(first) = first_peer { assert_eq!(peer, first); } else { first_peer = Some(peer); }
                relay.send_to(&buffer[..n], peer).await.unwrap();
            }
            let mut byte = [0; 1];
            assert_eq!(stream.read(&mut byte).await.unwrap(), 0);
            let _ = closed_tx.send(());
        });
        let (frames_tx, mut frames_rx) = mpsc::unbounded_channel();
        let (sessions_tx, mut sessions_rx) = mpsc::unbounded_channel();
        let mut runtime = UdpProxyRuntime::start(
            tokio::runtime::Handle::current(),
            Arc::new(move || Some(port)),
            Arc::new(move |frame| { let _ = frames_tx.send(frame); }),
            Arc::new(move |pid, name, destination| { let _ = sessions_tx.send((pid, name.to_owned(), destination)); }),
        );
        let meta = FrameMeta { adapter_idx: 9, source_mac: [1; 6], destination_mac: [2; 6] };
        let destinations: [SocketAddrV4; 2] = ["198.51.100.1:123".parse().unwrap(), "203.0.113.2:456".parse().unwrap()];
        for (index, destination) in destinations.iter().enumerate() {
            let mut frame = Vec::new();
            etherparse::PacketBuilder::ipv4([192, 0, 2, 10], destination.ip().octets(), 64)
                .udp(40000, destination.port()).write(&mut frame, &[index as u8]).unwrap();
            runtime.sender().send(InboundUdpPacket { frame, meta, pid: 42, exe_name: "example.exe".into(), socks_port: None }).await.unwrap();
        }
        let event = timeout(Duration::from_secs(3), sessions_rx.recv()).await.unwrap().unwrap();
        assert_eq!(event, (42, "example.exe".to_owned(), destinations[0]));
        for (index, destination) in destinations.iter().enumerate() {
            let frame = timeout(Duration::from_secs(3), frames_rx.recv()).await.unwrap().unwrap();
            assert_eq!(frame.adapter_idx, 9);
            assert_eq!(&frame.bytes[..14], &[1,1,1,1,1,1,2,2,2,2,2,2,8,0]);
            let parsed = etherparse::SlicedPacket::from_ip(&frame.bytes[14..]).unwrap();
            let ip = match parsed.net.unwrap() { etherparse::NetSlice::Ipv4(ip) => ip, _ => panic!() };
            let udp = match parsed.transport.unwrap() { etherparse::TransportSlice::Udp(udp) => udp, _ => panic!() };
            assert_eq!(ip.header().source(), destination.ip().octets());
            assert_eq!(ip.header().destination(), [192, 0, 2, 10]);
            assert_eq!(udp.source_port(), destination.port());
            assert_eq!(udp.destination_port(), 40000);
            assert_eq!(udp.payload(), &[index as u8]);
        }
        assert!(sessions_rx.try_recv().is_err());
        runtime.stop();
        timeout(Duration::from_secs(3), closed_rx).await.unwrap().unwrap();
        server.await.unwrap();
    }

    #[tokio::test]
    async fn association_uses_unspecified_relay_and_preserves_endpoint() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let proxy = match listener.local_addr().unwrap() { SocketAddr::V4(v) => v, _ => unreachable!() };
        let relay = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let port = relay.local_addr().unwrap().port();
        let server = tokio::spawn(async move {
            let (mut stream, _) = listener.accept().await.unwrap();
            let mut greeting = [0; 3]; stream.read_exact(&mut greeting).await.unwrap();
            assert_eq!(greeting, [5, 1, 0]); stream.write_all(&[5, 0]).await.unwrap();
            let mut req = [0; 10]; stream.read_exact(&mut req).await.unwrap();
            assert_eq!(req, [5, 3, 0, 1, 0, 0, 0, 0, 0, 0]);
            stream.write_all(&[5, 0, 0, 1, 0, 0, 0, 0, (port >> 8) as u8, port as u8]).await.unwrap();
            let mut data = [0; 100];
            for _ in 0..2 { let (n, peer) = relay.recv_from(&mut data).await.unwrap(); relay.send_to(&data[..n], peer).await.unwrap(); }
            let mut byte = [0; 1]; assert_eq!(stream.read(&mut byte).await.unwrap(), 0);
        });
        let (control, socket) = socks5_udp_associate(proxy, Duration::from_secs(2)).await.unwrap();
        for destination in ["1.2.3.4:5", "8.8.8.8:53"] {
            let destination = destination.parse().unwrap();
            socket.send(&encode_datagram(destination, b"x").unwrap()).await.unwrap();
            let mut data = [0; 100]; let n = socket.recv(&mut data).await.unwrap();
            assert_eq!(decode_datagram(&data[..n]), Some((destination, &b"x"[..])));
        }
        drop(control); server.await.unwrap();
    }
}

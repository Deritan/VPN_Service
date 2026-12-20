//! Building blocks for the TCP packet stack. This module is not wired into the interceptor.

use std::{io, net::SocketAddrV4, time::Duration};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::TcpStream,
    time::timeout,
};

use std::collections::{HashMap, VecDeque};
use smoltcp::{
    iface::{Config, Interface, SocketHandle, SocketSet},
    phy::{Checksum, Device, DeviceCapabilities, Medium, RxToken, TxToken},
    socket::tcp,
    time::Instant,
    wire::{HardwareAddress, IpAddress, IpCidr, Ipv4Address, Ipv4Cidr},
};

/// An IP-only device. Inbound checksums may be incomplete due to TX offload.
#[derive(Default)]
pub struct VirtualIpDevice {
    incoming: VecDeque<Vec<u8>>,
    outgoing: VecDeque<Vec<u8>>,
}

impl VirtualIpDevice {
    pub fn push(&mut self, packet: Vec<u8>) { self.incoming.push_back(packet); }
    pub fn pop(&mut self) -> Option<Vec<u8>> { self.outgoing.pop_front() }
}

pub struct IpRxToken(Vec<u8>);
pub struct IpTxToken<'a>(&'a mut VecDeque<Vec<u8>>);

impl RxToken for IpRxToken {
    fn consume<R, F>(self, f: F) -> R where F: FnOnce(&[u8]) -> R { f(&self.0) }
}
impl TxToken for IpTxToken<'_> {
    fn consume<R, F>(self, len: usize, f: F) -> R where F: FnOnce(&mut [u8]) -> R {
        let mut packet = vec![0; len];
        let result = f(&mut packet);
        self.0.push_back(packet);
        result
    }
}
impl Device for VirtualIpDevice {
    type RxToken<'a> = IpRxToken;
    type TxToken<'a> = IpTxToken<'a>;
    fn receive(&mut self, _timestamp: Instant) -> Option<(Self::RxToken<'_>, Self::TxToken<'_>)> {
        self.incoming.pop_front().map(|packet| (IpRxToken(packet), IpTxToken(&mut self.outgoing)))
    }
    fn transmit(&mut self, _timestamp: Instant) -> Option<Self::TxToken<'_>> { Some(IpTxToken(&mut self.outgoing)) }
    fn capabilities(&self) -> DeviceCapabilities {
        let mut caps = DeviceCapabilities::default();
        caps.medium = Medium::Ip;
        caps.max_transmission_unit = 1500;
        caps.checksum.ipv4 = Checksum::Tx;
        caps.checksum.tcp = Checksum::Tx;
        caps
    }
}

#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq)]
pub struct TcpFlow {
    pub source: SocketAddrV4,
    pub destination: SocketAddrV4,
}

#[derive(Clone, Copy, Debug)]
pub struct FrameMeta {
    pub adapter_idx: usize,
    pub source_mac: [u8; 6],
    pub destination_mac: [u8; 6],
}

#[derive(Debug)]
pub struct EthernetFrame {
    pub adapter_idx: usize,
    pub bytes: Vec<u8>,
}

#[derive(Clone, Copy, Debug)]
pub struct FlowEntry {
    pub socket: SocketHandle,
    pub meta: FrameMeta,
    last_activity: Instant,
    time_wait_since: Option<Instant>,
}

fn tcp_flow(packet: &[u8]) -> Option<(TcpFlow, bool)> {
    let parsed = etherparse::SlicedPacket::from_ip(packet).ok()?;
    let ip = match parsed.net? { etherparse::NetSlice::Ipv4(ip) => ip, _ => return None };
    if ip.header().more_fragments() || ip.header().fragments_offset().value() != 0 { return None; }
    let tcp = match parsed.transport? { etherparse::TransportSlice::Tcp(tcp) => tcp, _ => return None };
    Some((TcpFlow {
        source: SocketAddrV4::new(ip.header().source().into(), tcp.source_port()),
        destination: SocketAddrV4::new(ip.header().destination().into(), tcp.destination_port()),
    }, tcp.syn() && !tcp.ack() && !tcp.rst()))
}

fn should_remove(state: tcp::State, last_activity: Instant, time_wait_since: &mut Option<Instant>, now: Instant) -> bool {
    let expired_time_wait = if state == tcp::State::TimeWait {
        let since = *time_wait_since.get_or_insert(now);
        now >= since + smoltcp::time::Duration::from_secs(5)
    } else {
        *time_wait_since = None;
        false
    };
    state == tcp::State::Closed || expired_time_wait || now >= last_activity + smoltcp::time::Duration::from_secs(120)
}

/// Standalone TCP stack; callers retain responsibility for forwarding socket data.
pub struct TcpStack {
    pub device: VirtualIpDevice,
    pub interface: Interface,
    pub sockets: SocketSet<'static>,
    pub flows: HashMap<TcpFlow, FlowEntry>,
}

impl TcpStack {
    pub fn new(now: Instant) -> Self {
        let mut device = VirtualIpDevice::default();
        let config = Config::new(HardwareAddress::Ip);
        let mut interface = Interface::new(config, &mut device, now);
        let address = Ipv4Address::new(0, 0, 0, 1);
        interface.update_ip_addrs(|addresses| {
            addresses.push(IpCidr::Ipv4(Ipv4Cidr::new(address, 32))).unwrap();
        });
        interface.routes_mut().add_default_ipv4_route(address).unwrap();
        interface.set_any_ip(true);
        Self { device, interface, sockets: SocketSet::new(vec![]), flows: HashMap::new() }
    }

    /// Register a new flow before polling its initial SYN.
    pub fn listen(&mut self, flow: TcpFlow, meta: FrameMeta, now: Instant) -> Result<SocketHandle, tcp::ListenError> {
        if let Some(entry) = self.flows.get(&flow) { return Ok(entry.socket); }
        let mut socket = tcp::Socket::new(tcp::SocketBuffer::new(vec![0; 128 * 1024]), tcp::SocketBuffer::new(vec![0; 128 * 1024]));
        let ip = flow.destination.ip().octets();
        socket.listen((IpAddress::Ipv4(Ipv4Address::new(ip[0], ip[1], ip[2], ip[3])), flow.destination.port()))?;
        let handle = self.sockets.add(socket);
        self.flows.insert(flow, FlowEntry { socket: handle, meta, last_activity: now, time_wait_since: None });
        Ok(handle)
    }

    /// Queue an IPv4 TCP packet, registering a listener for a new SYN.
    pub fn receive(&mut self, packet: Vec<u8>, meta: FrameMeta, now: Instant) -> Result<bool, tcp::ListenError> {
        let Some((flow, initial_syn)) = tcp_flow(&packet) else { return Ok(false); };
        if !self.flows.contains_key(&flow) {
            if !initial_syn { return Ok(false); }
            self.listen(flow, meta, now)?;
        }
        let entry = self.flows.get_mut(&flow).unwrap();
        if entry.meta.adapter_idx != meta.adapter_idx { return Ok(false); }
        entry.last_activity = now;
        self.device.push(packet);
        Ok(true)
    }

    /// Drive timers and return Ethernet frames for the originating adapters.
    pub fn poll(&mut self, now: Instant) -> Vec<EthernetFrame> {
        self.interface.poll(now, &mut self.device, &mut self.sockets);
        let mut frames = Vec::new();
        while let Some(packet) = self.device.pop() {
            let Some((reverse, _)) = tcp_flow(&packet) else { continue; };
            let flow = TcpFlow { source: reverse.destination, destination: reverse.source };
            if let Some(entry) = self.flows.get_mut(&flow) {
                entry.last_activity = now;
                let mut bytes = Vec::with_capacity(14 + packet.len());
                bytes.extend_from_slice(&entry.meta.source_mac);
                bytes.extend_from_slice(&entry.meta.destination_mac);
                bytes.extend_from_slice(&[0x08, 0x00]);
                bytes.extend_from_slice(&packet);
                frames.push(EthernetFrame { adapter_idx: entry.meta.adapter_idx, bytes });
            }
        }
        self.cleanup(now);
        frames
    }

    pub fn remove(&mut self, flow: &TcpFlow) -> bool {
        if let Some(entry) = self.flows.remove(flow) {
            self.sockets.remove(entry.socket);
            true
        } else { false }
    }

    pub fn cleanup(&mut self, now: Instant) {
        let closed: Vec<_> = self.flows.iter_mut().filter_map(|(flow, entry)| {
            let state = self.sockets.get::<tcp::Socket>(entry.socket).state();
            should_remove(state, entry.last_activity, &mut entry.time_wait_since, now).then_some(*flow)
        }).collect();
        for flow in closed { self.remove(&flow); }
    }
}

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

    fn syn(destination: [u8; 4]) -> Vec<u8> {
        let mut packet = Vec::new();
        etherparse::PacketBuilder::ipv4([192, 0, 2, 10], destination, 64)
            .tcp(40000, 80, 123, 4096)
            .syn()
            .write(&mut packet, &[])
            .unwrap();
        packet
    }

    #[test]
    fn syn_to_assigned_address_produces_valid_syn_ack() {
        let mut stack = TcpStack::new(Instant::from_millis(0));
        let flow = TcpFlow { source: "192.0.2.10:40000".parse().unwrap(), destination: "0.0.0.1:80".parse().unwrap() };
        let meta = FrameMeta { adapter_idx: 7, source_mac: [1; 6], destination_mac: [2; 6] };
        assert!(stack.receive(syn([0, 0, 0, 1]), meta, Instant::from_millis(0)).unwrap());
        assert!(stack.flows.contains_key(&flow));
        let frames = stack.poll(Instant::from_millis(1));
        let frame = &frames[0];
        assert_eq!(frame.adapter_idx, 7);
        assert_eq!(&frame.bytes[..14], &[1, 1, 1, 1, 1, 1, 2, 2, 2, 2, 2, 2, 8, 0]);
        let parsed = etherparse::SlicedPacket::from_ip(&frame.bytes[14..]).unwrap();
        let ip = match parsed.net.unwrap() { etherparse::NetSlice::Ipv4(ip) => ip, _ => panic!("IPv4 expected") };
        let tcp = match parsed.transport.unwrap() { etherparse::TransportSlice::Tcp(tcp) => tcp, _ => panic!("TCP expected") };
        assert_eq!(ip.header().source(), [0, 0, 0, 1]);
        assert_eq!(ip.header().destination(), [192, 0, 2, 10]);
        assert_eq!(ip.header().to_header().calc_header_checksum(), ip.header().header_checksum());
        assert!(tcp.syn() && tcp.ack());
        assert_eq!(tcp.acknowledgment_number(), 124);
        assert_eq!(tcp.calc_checksum_ipv4(ip.header().source(), ip.header().destination()).unwrap(), tcp.checksum());
    }

    #[test]
    fn any_ip_accepts_unassigned_destination() {
        let mut stack = TcpStack::new(Instant::from_millis(0));
        let flow = TcpFlow { source: "192.0.2.10:40000".parse().unwrap(), destination: "198.51.100.20:80".parse().unwrap() };
        let meta = FrameMeta { adapter_idx: 0, source_mac: [1; 6], destination_mac: [2; 6] };
        assert!(stack.receive(syn([198, 51, 100, 20]), meta, Instant::from_millis(0)).unwrap());
        let handle = stack.flows[&flow].socket;
        let frames = stack.poll(Instant::from_millis(1));
        let parsed = etherparse::SlicedPacket::from_ip(&frames[0].bytes[14..]).unwrap();
        let ip = match parsed.net.unwrap() { etherparse::NetSlice::Ipv4(ip) => ip, _ => panic!("IPv4 expected") };
        let tcp = match parsed.transport.unwrap() { etherparse::TransportSlice::Tcp(tcp) => tcp, _ => panic!("TCP expected") };
        assert_eq!(ip.header().source(), [198, 51, 100, 20]);
        assert_eq!(ip.header().destination(), [192, 0, 2, 10]);
        assert_eq!(ip.header().to_header().calc_header_checksum(), ip.header().header_checksum());
        assert!(tcp.syn() && tcp.ack() && !tcp.rst());
        assert_eq!(tcp.acknowledgment_number(), 124);
        assert_eq!(tcp.calc_checksum_ipv4(ip.header().source(), ip.header().destination()).unwrap(), tcp.checksum());
        assert_eq!(stack.sockets.get::<tcp::Socket>(handle).state(), tcp::State::SynReceived);
    }

    #[test]
    fn cleanup_policy_time_wait_and_idle() {
        let at = Instant::from_millis;
        let mut time_wait = None;
        assert!(!should_remove(tcp::State::TimeWait, at(0), &mut time_wait, at(1000)));
        assert!(!should_remove(tcp::State::TimeWait, at(0), &mut time_wait, at(5999)));
        assert!(should_remove(tcp::State::TimeWait, at(0), &mut time_wait, at(6000)));
        assert!(should_remove(tcp::State::Closed, at(0), &mut None, at(0)));
        assert!(!should_remove(tcp::State::Established, at(1000), &mut None, at(120999)));
        assert!(should_remove(tcp::State::Established, at(1000), &mut None, at(121000)));
    }

    #[test]
    fn retransmit_and_cleanup() {
        let mut stack = TcpStack::new(Instant::from_millis(0));
        let meta = FrameMeta { adapter_idx: 3, source_mac: [1; 6], destination_mac: [2; 6] };
        let packet = syn([198, 51, 100, 20]);
        stack.receive(packet.clone(), meta, Instant::from_millis(0)).unwrap();
        assert_eq!(stack.poll(Instant::from_millis(0)).len(), 1);
        stack.receive(packet, meta, Instant::from_millis(100)).unwrap();
        stack.poll(Instant::from_millis(100));
        assert_eq!(stack.flows.len(), 1);
        stack.cleanup(Instant::from_millis(120100));
        assert!(stack.flows.is_empty());
        assert_eq!(stack.sockets.iter().count(), 0);
    }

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

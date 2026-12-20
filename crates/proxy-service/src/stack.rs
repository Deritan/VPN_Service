//! Building blocks for the TCP packet stack. This module is not wired into the interceptor.

use std::{io, net::{Ipv4Addr, SocketAddrV4}, sync::{Arc, atomic::{AtomicBool, Ordering}}, thread, time::Duration};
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
    socks_port: Option<u16>,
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
    state == tcp::State::Closed || expired_time_wait || (matches!(state, tcp::State::Listen | tcp::State::SynReceived) && now >= last_activity + smoltcp::time::Duration::from_secs(120))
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
        self.flows.insert(flow, FlowEntry { socket: handle, meta, socks_port: None, last_activity: now, time_wait_since: None });
        Ok(handle)
    }

    /// Queue an IPv4 TCP packet, registering a listener for a new SYN.
    pub fn receive(&mut self, packet: Vec<u8>, meta: FrameMeta, now: Instant) -> Result<bool, tcp::ListenError> {
        self.receive_with_port(packet, meta, now, None)
    }

    fn receive_with_port(&mut self, mut packet: Vec<u8>, meta: FrameMeta, now: Instant, socks_port: Option<u16>) -> Result<bool, tcp::ListenError> {
        if packet.len() >= 20 && packet[0] >> 4 == 4 && packet[2..4] == [0, 0] {
            let Ok(len) = u16::try_from(packet.len()) else { return Ok(false); };
            packet[2..4].copy_from_slice(&len.to_be_bytes());
        }
        let Some((flow, initial_syn)) = tcp_flow(&packet) else { return Ok(false); };
        if !self.flows.contains_key(&flow) {
            if !initial_syn { return Ok(false); }
            self.listen(flow, meta, now)?;
            self.flows.get_mut(&flow).unwrap().socks_port = socks_port;
        }
        let entry = self.flows.get_mut(&flow).unwrap();
        if entry.meta.adapter_idx != meta.adapter_idx { return Ok(false); }
        let ip_header = usize::from(packet[0] & 0x0f) * 4;
        let total_len = usize::from(u16::from_be_bytes([packet[2], packet[3]]));
        if total_len > 1500 {
            let tcp_header = usize::from(packet[ip_header + 12] >> 4) * 4;
            let header_len = ip_header + tcp_header;
            let flags = packet[ip_header + 13];
            // The urgent pointer cannot be copied unchanged across segments.
            if header_len >= 1500 || flags & 0x20 != 0 { return Ok(false); }
            let sequence = u32::from_be_bytes(packet[ip_header + 4..ip_header + 8].try_into().unwrap());
            let payload = &packet[header_len..total_len];
            let chunk_size = 1500 - header_len;
            for (index, chunk) in payload.chunks(chunk_size).enumerate() {
                let offset = index * chunk_size;
                let mut segment = packet[..header_len].to_vec();
                segment.extend_from_slice(chunk);
                let len = (segment.len() as u16).to_be_bytes();
                segment[2..4].copy_from_slice(&len);
                let seq = sequence.wrapping_add(offset as u32)
                    .wrapping_add(u32::from(index != 0 && flags & 0x02 != 0));
                segment[ip_header + 4..ip_header + 8].copy_from_slice(&seq.to_be_bytes());
                if index != 0 { segment[ip_header + 13] &= !(0x02 | 0x80); }
                if offset + chunk.len() != payload.len() { segment[ip_header + 13] &= !(0x01 | 0x08); }
                self.device.push(segment);
            }
        } else {
            self.device.push(packet);
        }
        entry.last_activity = now;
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

pub struct InboundTcpPacket {
    pub ipv4_bytes: Vec<u8>,
    pub meta: FrameMeta,
    pub socks_port: Option<u16>,
}

struct Bridge {
    to_proxy: Option<tokio::sync::mpsc::Sender<Vec<u8>>>,
    from_proxy: tokio::sync::mpsc::Receiver<Vec<u8>>,
    task: tokio::task::JoinHandle<()>,
    pending: Option<(Vec<u8>, usize)>,
    input_closed: bool,
    output_closed: bool,
    failed: Arc<AtomicBool>,
}

pub struct TcpProxyRuntime {
    sender: crossbeam_channel::Sender<InboundTcpPacket>,
    stopped: Arc<AtomicBool>,
    thread: Option<thread::JoinHandle<()>>,
    wake: crossbeam_channel::Sender<()>,
}

impl TcpProxyRuntime {
    pub fn start(
        handle: tokio::runtime::Handle,
        socks_port: Arc<dyn Fn() -> Option<u16> + Send + Sync>,
        output: Arc<dyn Fn(EthernetFrame) + Send + Sync>,
    ) -> io::Result<Self> {
        let (sender, receiver) = crossbeam_channel::bounded::<InboundTcpPacket>(4096);
        let (wake_tx, wake_rx) = crossbeam_channel::bounded::<()>(1);
        let wake = wake_tx.clone();
        let stopped = Arc::new(AtomicBool::new(false));
        let stop = Arc::clone(&stopped);
        let thread = thread::Builder::new().name("tcp-proxy-stack".into()).spawn(move || {
            let start = std::time::Instant::now();
            let now = || Instant::from_millis(start.elapsed().as_millis().min(i64::MAX as u128) as i64);
            let mut stack = TcpStack::new(now());
            let mut bridges: HashMap<TcpFlow, Bridge> = HashMap::new();
            while !stop.load(Ordering::Acquire) {
                let wait = stack.interface.poll_delay(now(), &stack.sockets)
                    .map(|delay| Duration::from_millis(delay.total_millis().clamp(1, 50)))
                    .unwrap_or(Duration::from_millis(50));
                crossbeam_channel::select! {
                    recv(receiver) -> packet => if let Ok(packet) = packet {
                        let _ = stack.receive_with_port(packet.ipv4_bytes, packet.meta, now(), packet.socks_port);
                    },
                    recv(wake_rx) -> _ => {},
                    default(wait) => {},
                }
                for packet in receiver.try_iter().take(127) {
                    let _ = stack.receive_with_port(packet.ipv4_bytes, packet.meta, now(), packet.socks_port);
                }
                for frame in stack.poll(now()) { output(frame); }
                for (&flow, entry) in &stack.flows {
                    if bridges.contains_key(&flow) { continue; }
                    let (to_proxy, mut outgoing) = tokio::sync::mpsc::channel::<Vec<u8>>(8);
                    let (incoming, from_proxy) = tokio::sync::mpsc::channel::<Vec<u8>>(8);
                    let port = entry.socks_port.or_else(|| socks_port());
                    let failed = Arc::new(AtomicBool::new(false));
                    let task_failed = Arc::clone(&failed);
                    let wake = wake_tx.clone();
                    let task = handle.spawn(async move {
                        let stream = match port {
                            Some(port) => socks5_connect(SocketAddrV4::new(Ipv4Addr::LOCALHOST, port), flow.destination, Duration::from_secs(10)).await,
                            None => Err(io::Error::new(io::ErrorKind::NotConnected, "SOCKS port unavailable")),
                        };
                        let stream = match stream {
                            Ok(stream) => stream,
                            Err(_) => { task_failed.store(true, Ordering::Release); drop(outgoing); drop(incoming); let _ = wake.try_send(()); return; }
                        };
                        let (mut reader, mut writer) = stream.into_split();
                        let send_wake = wake.clone();
                        let send_failed = Arc::clone(&task_failed);
                        let send = async move {
                            while let Some(data) = outgoing.recv().await {
                                let _ = send_wake.try_send(());
                                if writer.write_all(&data).await.is_err() { send_failed.store(true, Ordering::Release); let _ = send_wake.try_send(()); return; }
                            }
                            let _ = writer.shutdown().await;
                        };
                        let receive = async move {
                            let mut buf = vec![0; 16 * 1024];
                            loop {
                                match reader.read(&mut buf).await {
                                    Ok(0) => break,
                                    Err(_) => { task_failed.store(true, Ordering::Release); break; }
                                    Ok(n) => {
                                        if incoming.send(buf[..n].to_vec()).await.is_err() { break; }
                                        let _ = wake.try_send(());
                                    }
                                }
                            }
                            drop(incoming);
                            let _ = wake.try_send(());
                        };
                        tokio::join!(send, receive);
                    });
                    let _ = entry;
                    bridges.insert(flow, Bridge { to_proxy: Some(to_proxy), from_proxy, task, pending: None, input_closed: false, output_closed: false, failed });
                }
                for (flow, bridge) in bridges.iter_mut() {
                    let Some(entry) = stack.flows.get(flow) else { continue; };
                    let socket = stack.sockets.get_mut::<tcp::Socket>(entry.socket);
                    if bridge.failed.load(Ordering::Acquire) || bridge.to_proxy.as_ref().is_some_and(|sender| sender.is_closed()) {
                        socket.abort();
                        continue;
                    }
                    while socket.can_recv() {
                        let Some(Ok(permit)) = bridge.to_proxy.as_ref().map(|sender| sender.try_reserve()) else { break; };
                        let _ = socket.recv(|data| {
                            let n = data.len().min(16 * 1024);
                            permit.send(data[..n].to_vec());
                            (n, ())
                        });
                    }
                    if !socket.may_recv() && socket.recv_queue() == 0 && !bridge.input_closed && socket.state() != tcp::State::SynReceived && socket.state() != tcp::State::Listen {
                        bridge.input_closed = true;
                        // Closing the sender lets the proxy write half finish after queued data.
                        bridge.to_proxy = None;
                    }
                    loop {
                        if bridge.pending.is_none() && !bridge.output_closed {
                            match bridge.from_proxy.try_recv() {
                                Ok(data) => bridge.pending = Some((data, 0)),
                                Err(tokio::sync::mpsc::error::TryRecvError::Disconnected) => bridge.output_closed = true,
                                Err(tokio::sync::mpsc::error::TryRecvError::Empty) => {}
                            }
                        }
                        let Some((data, offset)) = &mut bridge.pending else { break; };
                        if !socket.can_send() { break; }
                        match socket.send_slice(&data[*offset..]) {
                            Ok(0) | Err(_) => break,
                            Ok(n) => *offset += n,
                        }
                        if *offset == data.len() { bridge.pending = None; }
                    }
                    if bridge.output_closed && bridge.pending.is_none() { socket.close(); }
                }
                bridges.retain(|flow, bridge| {
                    if stack.flows.contains_key(flow) { true } else { bridge.task.abort(); false }
                });
            }
            for (_, bridge) in bridges { bridge.task.abort(); }
        })?;
        Ok(Self { sender, stopped, thread: Some(thread), wake })
    }

    pub fn sender(&self) -> crossbeam_channel::Sender<InboundTcpPacket> { self.sender.clone() }

    pub fn stop(&mut self) {
        self.stopped.store(true, Ordering::Release);
        let _ = self.wake.try_send(());
        if let Some(thread) = self.thread.take() { let _ = thread.join(); }
    }
}

impl Drop for TcpProxyRuntime {
    fn drop(&mut self) { self.stop(); }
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

    #[tokio::test]
    async fn runtime_bridges_echo() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let server = tokio::spawn(async move {
            let (mut stream, _) = listener.accept().await.unwrap();
            let mut greeting = [0; 3];
            stream.read_exact(&mut greeting).await.unwrap();
            stream.write_all(&[5, 0]).await.unwrap();
            let mut request = [0; 10];
            stream.read_exact(&mut request).await.unwrap();
            assert_eq!(&request[4..8], &[198, 51, 100, 20]);
            stream.write_all(&[5, 0, 0, 1, 127, 0, 0, 1, 0, 1]).await.unwrap();
            let mut data = [0; 5];
            stream.read_exact(&mut data).await.unwrap();
            assert_eq!(&data, b"hello");
            stream.write_all(&data).await.unwrap();
        });
        let (frames, received) = crossbeam_channel::unbounded();
        let mut runtime = TcpProxyRuntime::start(tokio::runtime::Handle::current(), Arc::new(|| None), Arc::new(move |frame| { let _ = frames.send(frame); })).unwrap();
        let sender = runtime.sender();
        let meta = FrameMeta { adapter_idx: 7, source_mac: [1; 6], destination_mac: [2; 6] };
        sender.send(InboundTcpPacket { ipv4_bytes: syn([198, 51, 100, 20]), meta, socks_port: Some(port) }).unwrap();
        let result = tokio::task::spawn_blocking(move || {
            let frame = received.recv_timeout(Duration::from_secs(3)).unwrap();
            assert_eq!(frame.adapter_idx, 7);
            assert_eq!(&frame.bytes[..14], &[1, 1, 1, 1, 1, 1, 2, 2, 2, 2, 2, 2, 8, 0]);
            let parsed = etherparse::SlicedPacket::from_ip(&frame.bytes[14..]).unwrap();
            let tcp = match parsed.transport.unwrap() { etherparse::TransportSlice::Tcp(tcp) => tcp, _ => panic!() };
            assert!(tcp.syn() && tcp.ack());
            let ack = tcp.sequence_number().wrapping_add(1);
            let mut packet = Vec::new();
            etherparse::PacketBuilder::ipv4([192, 0, 2, 10], [198, 51, 100, 20], 64)
                .tcp(40000, 80, 124, 4096).ack(ack).write(&mut packet, &[]).unwrap();
            sender.send(InboundTcpPacket { ipv4_bytes: packet, meta, socks_port: None }).unwrap();
            let mut packet = Vec::new();
            etherparse::PacketBuilder::ipv4([192, 0, 2, 10], [198, 51, 100, 20], 64)
                .tcp(40000, 80, 124, 4096).ack(ack).psh().write(&mut packet, b"hello").unwrap();
            sender.send(InboundTcpPacket { ipv4_bytes: packet, meta, socks_port: None }).unwrap();
            let deadline = std::time::Instant::now() + Duration::from_secs(3);
            while let Ok(frame) = received.recv_timeout(deadline.saturating_duration_since(std::time::Instant::now())) {
                let parsed = etherparse::SlicedPacket::from_ip(&frame.bytes[14..]).unwrap();
                if let Some(etherparse::TransportSlice::Tcp(tcp)) = parsed.transport {
                    if tcp.payload() == b"hello" { assert_eq!(frame.adapter_idx, 7); assert_eq!(&frame.bytes[..12], &[1, 1, 1, 1, 1, 1, 2, 2, 2, 2, 2, 2]); return true; }
                }
            }
            false
        }).await.unwrap();
        runtime.stop();
        server.await.unwrap();
        assert!(result);
    }

    #[tokio::test]
    async fn runtime_aborts_when_proxy_unavailable() {
        let (frames, received) = crossbeam_channel::unbounded();
        let mut runtime = TcpProxyRuntime::start(
            tokio::runtime::Handle::current(),
            Arc::new(|| None),
            Arc::new(move |frame| { let _ = frames.send(frame); }),
        ).unwrap();
        runtime.sender().send(InboundTcpPacket {
            ipv4_bytes: syn([198, 51, 100, 20]),
            meta: FrameMeta { adapter_idx: 7, source_mac: [1; 6], destination_mac: [2; 6] },
            socks_port: None,
        }).unwrap();
        let result = tokio::task::spawn_blocking(move || {
            let deadline = std::time::Instant::now() + Duration::from_secs(3);
            while let Ok(frame) = received.recv_timeout(deadline.saturating_duration_since(std::time::Instant::now())) {
                let parsed = etherparse::SlicedPacket::from_ip(&frame.bytes[14..]).unwrap();
                if let Some(etherparse::TransportSlice::Tcp(tcp)) = parsed.transport {
                    if tcp.rst() { return true; }
                }
            }
            false
        }).await.unwrap();
        runtime.stop();
        assert!(result, "connection failure must emit a TCP reset");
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
    fn oversized_tcp_is_segmented_with_sequence_and_final_flags() {
        let now = Instant::from_millis(0);
        let mut stack = TcpStack::new(now);
        let meta = FrameMeta { adapter_idx: 0, source_mac: [1; 6], destination_mac: [2; 6] };
        stack.receive(syn([198, 51, 100, 20]), meta, now).unwrap();
        stack.device.incoming.clear();
        let payload: Vec<u8> = (0..4000).map(|i| i as u8).collect();
        let mut packet = Vec::new();
        etherparse::PacketBuilder::ipv4([192, 0, 2, 10], [198, 51, 100, 20], 64)
            .tcp(40000, 80, u32::MAX - 100, 4096).ack(1).psh().fin()
            .write(&mut packet, &payload).unwrap();
        packet[2..4].fill(0);
        packet[10..12].fill(0);
        packet[36..38].fill(0);
        assert!(stack.receive(packet, meta, now).unwrap());
        assert_eq!(stack.device.incoming.len(), 3);
        let mut reconstructed = Vec::new();
        for (index, segment) in stack.device.incoming.iter().enumerate() {
            assert!(segment.len() <= 1500);
            assert_eq!(u16::from_be_bytes([segment[2], segment[3]]) as usize, segment.len());
            let parsed = etherparse::SlicedPacket::from_ip(segment).unwrap();
            let tcp = match parsed.transport.unwrap() { etherparse::TransportSlice::Tcp(tcp) => tcp, _ => panic!() };
            assert_eq!(tcp.sequence_number(), (u32::MAX - 100).wrapping_add(reconstructed.len() as u32));
            assert_eq!(tcp.fin(), index == 2);
            assert_eq!(tcp.psh(), index == 2);
            reconstructed.extend_from_slice(tcp.payload());
        }
        assert_eq!(reconstructed, payload);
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
        assert!(!should_remove(tcp::State::Established, at(1000), &mut None, at(121000)));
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

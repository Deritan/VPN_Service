use anyhow::{Context, Result};
use arc_swap::ArcSwapOption;
use crossbeam_channel::{Receiver, Sender, bounded};
use dashmap::DashMap;
use etherparse::{NetSlice, SlicedPacket, TransportSlice};
use ndisapi::{
    DirectionFlags, EthMRequest, EthMRequestMut, FilterFlags, IntermediateBuffer, Ndisapi,
    NetworkAdapterInfo,
};
use proxy_common::config::RuleAction;
use proxy_common::logging::{LogCategory, LogLevel};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::thread::JoinHandle;
use std::time::{Duration, Instant};
use windows::Win32::Foundation::{CloseHandle, HANDLE, WAIT_OBJECT_0};
use windows::Win32::System::Threading::{
    CreateEventW, SetEvent, WaitForMultipleObjects,
};

use crate::AppState;
use crate::dns;
use crate::process_table::{PortOwner, Proto, is_bypass_ipv4};
use crate::stack::{EthernetFrame, FrameMeta, InboundTcpPacket, TcpProxyRuntime};
use crate::udp::{InboundUdpPacket, UdpProxyRuntime};

const BATCH_SIZE: usize = 128;

struct SharedNdisapi(Ndisapi);
unsafe impl Send for SharedNdisapi {}
unsafe impl Sync for SharedNdisapi {}

impl std::ops::Deref for SharedNdisapi {
    type Target = Ndisapi;
    fn deref(&self) -> &Self::Target {
        &self.0
    }
}

#[derive(Clone)]
struct PendingPacket {
    adapter_handle_raw: usize,
    data: Vec<u8>,
    proto: Proto,
    local_port: u16,
    local_ip: IpAddr,
    remote_ip: IpAddr,
    remote_port: u16,
    on_send: bool,
    generation: u64,
}

pub struct InterceptorController {
    enabled: AtomicBool,
    stop_event: usize,
    mode_event: usize,
    threads: std::sync::Mutex<Vec<JoinHandle<()>>>,
    generation: AtomicU64,
    dispatch_lock: std::sync::Mutex<()>,
    adapters: std::sync::Mutex<Vec<String>>,
    adapter_revision: AtomicU64,
}

impl InterceptorController {
    pub fn start(state: Arc<AppState>) -> Result<Arc<Self>> {
        let runtime_handle = tokio::runtime::Handle::try_current().context("Tokio runtime unavailable")?;
        let stop_ev = unsafe { CreateEventW(None, true, false, None)? };
        let mode_ev = unsafe { CreateEventW(None, false, false, None)? };

        let ctrl = Arc::new(Self {
            enabled: AtomicBool::new(state.enabled.load(Ordering::Relaxed)),
            stop_event: stop_ev.0 as usize,
            mode_event: mode_ev.0 as usize,
            threads: std::sync::Mutex::new(Vec::new()),
            generation: AtomicU64::new(0),
            dispatch_lock: std::sync::Mutex::new(()),
            adapters: std::sync::Mutex::new(state.config.load().adapters.clone()),
            adapter_revision: AtomicU64::new(0),
        });

        let ndis = Arc::new(SharedNdisapi(Ndisapi::new("NDISRD").context(
            "Не удалось открыть драйвер NDISRD (ndisrd.sys не установлен или не запущен)",
        )?));

        let tcp_sender = Arc::new(ArcSwapOption::<Sender<InboundTcpPacket>>::empty());
        let udp_sender = Arc::new(ArcSwapOption::<tokio::sync::mpsc::Sender<InboundUdpPacket>>::empty());
        let (pending_tx, pending_rx) = bounded::<PendingPacket>(2048);
        let (dns_tx, dns_rx) = bounded::<(PendingPacket, Option<PortOwner>)>(512);
        let dns_state = Arc::clone(&state);
        let dns_ndis = Arc::clone(&ndis);
        let dns_ctrl = Arc::clone(&ctrl);
        let dns_handle = std::thread::Builder::new()
            .name("dns-worker".into())
            .spawn(move || {
                run_dns_worker(dns_state, dns_ndis, dns_rx, dns_ctrl);
            })?;
        let log_throttle = Arc::new(DashMap::<(u32, IpAddr, u16), Instant>::new());

        let worker_state = Arc::clone(&state);
        let worker_ndis = Arc::clone(&ndis);
        let worker_throttle = Arc::clone(&log_throttle);
        let worker_ctrl = Arc::clone(&ctrl);
        let worker_tcp = Arc::clone(&tcp_sender);
        let worker_udp = Arc::clone(&udp_sender);
        let worker_handle = std::thread::Builder::new()
            .name("port-resolver".into())
            .spawn(move || {
                run_pending_worker(
                    worker_state,
                    worker_ndis,
                    pending_rx,
                    worker_throttle,
                    dns_tx,
                    worker_ctrl,
                    worker_tcp,
                    worker_udp,
                );
            })?;

        let main_state = Arc::clone(&state);
        let main_ctrl = Arc::clone(&ctrl);
        let main_ndis = Arc::clone(&ndis);
        let main_throttle = Arc::clone(&log_throttle);
        let main_handle = std::thread::Builder::new()
            .name("ndisapi-loop".into())
            .spawn(move || {
                if let Err(e) = run_ndisapi_loop(
                    main_state.clone(),
                    main_ctrl,
                    main_ndis,
                    pending_tx,
                    main_throttle,
                    runtime_handle,
                    tcp_sender,
                    udp_sender,
                ) {
                    main_state.log(
                        LogLevel::Error,
                        LogCategory::Interceptor,
                        None,
                        None,
                        None,
                        format!("Ошибка потока перехвата NDISAPI: {e:#}"),
                    );
                }
            })?;

        if let Ok(mut g) = ctrl.threads.lock() {
            g.push(main_handle);
            g.push(worker_handle);
            g.push(dns_handle);
        }

        Ok(ctrl)
    }

    pub fn set_enabled(&self, enabled: bool) {
        let _guard = self.dispatch_lock.lock().unwrap_or_else(|e| e.into_inner());
        if self.enabled.swap(enabled, Ordering::SeqCst) != enabled {
            self.generation.fetch_add(1, Ordering::SeqCst);
        }
        unsafe {
            let _ = SetEvent(HANDLE(self.mode_event as _));
        }
    }

    /// Replace the adapter selection. An empty list selects all eligible adapters.
    /// Rebinding is asynchronous; existing proxy sessions are invalidated immediately.
    pub fn set_adapters(&self, adapters: Vec<String>) {
        let _guard = self.dispatch_lock.lock().unwrap_or_else(|e| e.into_inner());
        let mut selected = self.adapters.lock().unwrap_or_else(|e| e.into_inner());
        if *selected != adapters {
            *selected = adapters;
            self.generation.fetch_add(1, Ordering::SeqCst);
            self.adapter_revision.fetch_add(1, Ordering::SeqCst);
            unsafe { let _ = SetEvent(HANDLE(self.mode_event as _)); }
        }
    }

    pub fn stop(&self) {
        self.set_enabled(false);
        unsafe {
            let _ = SetEvent(HANDLE(self.stop_event as _));
        }
        if let Ok(mut g) = self.threads.lock() {
            for h in g.drain(..) {
                let _ = h.join();
            }
        }
    }
}

impl Drop for InterceptorController {
    fn drop(&mut self) {
        unsafe {
            let _ = SetEvent(HANDLE(self.stop_event as _));
            if self.stop_event != 0 {
                let _ = CloseHandle(HANDLE(self.stop_event as _));
            }
            if self.mode_event != 0 {
                let _ = CloseHandle(HANDLE(self.mode_event as _));
            }
        }
    }
}

struct ManagedAdapter {
    info: NetworkAdapterInfo,
    packet_event: HANDLE,
}

struct AdaptersGuard {
    ndis: Arc<SharedNdisapi>,
    adapters: Vec<ManagedAdapter>,
    active_mode: bool,
}

impl AdaptersGuard {
    fn set_tunnel_mode(&mut self, enable: bool, state: &AppState) {
        if enable == self.active_mode {
            return;
        }
        let flags = if enable {
            FilterFlags::MSTCP_FLAG_SENT_RECEIVE_TUNNEL
        } else {
            FilterFlags::empty()
        };

        for ad in &self.adapters {
            if let Err(e) = self.ndis.set_adapter_mode(ad.info.get_handle(), flags) {
                state.log(
                    LogLevel::Warn,
                    LogCategory::Interceptor,
                    None,
                    None,
                    None,
                    format!(
                        "Не удалось сменить режим адаптера {}: {e:#}",
                        ad.info.get_name()
                    ),
                );
            }
            if !enable {
                let _ = self.ndis.flush_adapter_packet_queue(ad.info.get_handle());
            }
        }
        self.active_mode = enable;
        state.log(
            LogLevel::Info,
            LogCategory::Interceptor,
            None,
            None,
            None,
            if enable {
                format!(
                    "Адаптеры ({}) переведены в TUNNEL-режим",
                    self.adapters.len()
                )
            } else {
                "Адаптеры переведены в режим Pass-Through (mode = 0)".into()
            },
        );
    }
}

impl Drop for AdaptersGuard {
    fn drop(&mut self) {
        for ad in &self.adapters {
            let _ = self
                .ndis
                .set_adapter_mode(ad.info.get_handle(), FilterFlags::empty());
            let _ = self.ndis.flush_adapter_packet_queue(ad.info.get_handle());
            let _ = self
                .ndis
                .set_packet_event(ad.info.get_handle(), unsafe { std::mem::zeroed() });
            if !ad.packet_event.is_invalid() {
                unsafe {
                    let _ = CloseHandle(ad.packet_event);
                }
            }
        }
    }
}

fn adapter_selected(name: &str, selection: &[String]) -> bool {
    selection.is_empty() || selection.iter().any(|item| {
        name.eq_ignore_ascii_case(item)
            || name.rsplit_once('{').is_some_and(|(_, suffix)| {
                let guid = format!("{{{suffix}");
                guid.eq_ignore_ascii_case(item)
            })
    })
}

fn select_active_adapters(
    ndis: &Arc<SharedNdisapi>,
    state: &AppState,
    selection: &[String],
) -> Result<Vec<ManagedAdapter>> {
    let all = ndis
        .get_tcpip_bound_adapters_info()
        .context("get_tcpip_bound_adapters_info failed")?;

    let mut selected = Vec::new();
    for info in all {
        let name = info.get_name();
        if !adapter_selected(&name, selection) {
            continue;
        }

        let ev = match unsafe { CreateEventW(None, false, false, None) } {
            Ok(event) => event,
            Err(error) => {
                state.log(LogLevel::Warn, LogCategory::Interceptor, None, None, None,
                    format!("Skipping adapter {name}: CreateEventW failed: {error}"));
                continue;
            }
        };
        let ndis_ev = unsafe { std::mem::transmute_copy(&ev) };
        if let Err(e) = ndis.set_packet_event(info.get_handle(), ndis_ev) {
            unsafe {
                let _ = CloseHandle(ev);
            }
            state.log(
                LogLevel::Warn,
                LogCategory::Interceptor,
                None,
                None,
                None,
                format!("Пропуск адаптера {name}: set_packet_event error: {e:#}"),
            );
            continue;
        }

        state.log(
            LogLevel::Info,
            LogCategory::Interceptor,
            None,
            None,
            None,
            format!("Подключён адаптер для перехвата: {name}"),
        );
        selected.push(ManagedAdapter {
            info,
            packet_event: ev,
        });
    }

    Ok(selected)
}

fn run_ndisapi_loop(
    state: Arc<AppState>,
    ctrl: Arc<InterceptorController>,
    ndis: Arc<SharedNdisapi>,
    pending_tx: Sender<PendingPacket>,
    log_throttle: Arc<DashMap<(u32, IpAddr, u16), Instant>>,
    runtime_handle: tokio::runtime::Handle,
    tcp_sender: Arc<ArcSwapOption<Sender<InboundTcpPacket>>>,
    udp_sender: Arc<ArcSwapOption<tokio::sync::mpsc::Sender<InboundUdpPacket>>>,
) -> Result<()> {
    let mut tcp_runtime: Option<TcpProxyRuntime> = None;
    let mut udp_runtime: Option<UdpProxyRuntime> = None;
    let mut guard = AdaptersGuard {
        ndis: Arc::clone(&ndis),
        adapters: Vec::new(),
        active_mode: false,
    };
    let mut bound_revision = None;

    let socks_state = Arc::clone(&state);
    let socks_port = Arc::new(move || socks_state.mihomo.snapshot().socks_port);
    let mut runtime_generation = None;

    let stop_handle = HANDLE(ctrl.stop_event as _);
    let mode_handle = HANDLE(ctrl.mode_event as _);

    let mut buffers: Vec<IntermediateBuffer> =
        (0..BATCH_SIZE).map(|_| IntermediateBuffer::new()).collect();
    let mut last_cleanup = Instant::now();

    loop {
        if last_cleanup.elapsed() >= Duration::from_secs(10) {
            state
                .process_table
                .cleanup_stale(Duration::from_secs(120), Duration::from_secs(60));
            log_throttle.retain(|_, ts| ts.elapsed() < Duration::from_secs(10));
            last_cleanup = Instant::now();
        }

        let revision = ctrl.adapter_revision.load(Ordering::SeqCst);
        if bound_revision != Some(revision) {
            // Drop the old guard before registering events on any adapter again.
            guard.set_tunnel_mode(false, &state);
            drop(guard);
            let selection = ctrl.adapters.lock().unwrap_or_else(|e| e.into_inner()).clone();
            let adapters = match select_active_adapters(&ndis, &state, &selection) {
                Ok(adapters) => adapters,
                Err(error) => {
                    state.log(LogLevel::Warn, LogCategory::Interceptor, None, None, None,
                        format!("Adapter selection failed: {error:#}"));
                    Vec::new()
                }
            };
            guard = AdaptersGuard { ndis: Arc::clone(&ndis), adapters, active_mode: false };
            bound_revision = Some(revision);
        }
        let enabled_now = ctrl.enabled.load(Ordering::Relaxed);
        let generation = ctrl.generation.load(Ordering::SeqCst);
        if runtime_generation.is_some_and(|g| g != generation) || !enabled_now {
            tcp_sender.store(None);
            udp_sender.store(None);
            if let Some(mut runtime) = udp_runtime.take() {
                runtime.stop();
            }
            if let Some(mut runtime) = tcp_runtime.take() {
                runtime.stop();
            }
            runtime_generation = None;
        }
        if enabled_now && tcp_runtime.is_none() {
            let output_ndis = Arc::clone(&ndis);
            let output_ctrl = Arc::clone(&ctrl);
            let output = Arc::new(move |frame: EthernetFrame| {
                let _lock = output_ctrl.dispatch_lock.lock().unwrap_or_else(|e| e.into_inner());
                if output_ctrl.enabled.load(Ordering::SeqCst)
                    && output_ctrl.generation.load(Ordering::SeqCst) == generation {
                    inject_frame(&output_ndis, frame.adapter_idx, &frame.bytes, false);
                }
            });
            match TcpProxyRuntime::start(runtime_handle.clone(), socks_port.clone(), output) {
                Ok(runtime) => {
                    tcp_sender.store(Some(Arc::new(runtime.sender())));
                    tcp_runtime = Some(runtime);
                    runtime_generation = Some(generation);
                }
                Err(error) => state.log(LogLevel::Error, LogCategory::Interceptor, None, None, None,
                    format!("TCP proxy runtime unavailable: {error}")),
            }
        }
        if enabled_now && udp_runtime.is_none() {
            let output_ndis = Arc::clone(&ndis);
            let output_ctrl = Arc::clone(&ctrl);
            let output = Arc::new(move |frame: EthernetFrame| {
                let _lock = output_ctrl.dispatch_lock.lock().unwrap_or_else(|e| e.into_inner());
                if output_ctrl.enabled.load(Ordering::SeqCst)
                    && output_ctrl.generation.load(Ordering::SeqCst) == generation {
                    inject_frame(&output_ndis, frame.adapter_idx, &frame.bytes, false);
                }
            });
            let log_state = Arc::clone(&state);
            let on_session = Arc::new(move |pid: u32, exe: &str, destination: std::net::SocketAddrV4| {
                log_state.log(LogLevel::Info, LogCategory::Interceptor, Some(pid), Some(exe.to_owned()),
                    Some("PROXY".into()), format!("[{exe}/{pid}] [UDP] [{destination}] -> PROXY (socks5-udp)"));
            });
            let runtime = UdpProxyRuntime::start(runtime_handle.clone(), socks_port.clone(), output, on_session);
            udp_sender.store(Some(Arc::new(runtime.sender())));
            udp_runtime = Some(runtime);
            runtime_generation = Some(generation);
        }
        guard.set_tunnel_mode(enabled_now, &state);

        let mut wait_handles = vec![stop_handle, mode_handle];
        if enabled_now {
            for ad in &guard.adapters {
                wait_handles.push(ad.packet_event);
            }
        }

        let wait_res = unsafe { WaitForMultipleObjects(&wait_handles, false, 1000) };
        if wait_res == WAIT_OBJECT_0 {
            // stop_event
            break;
        }
        if wait_res.0 == WAIT_OBJECT_0.0 + 1 {
            // The auto-reset event has already been consumed by the wait.
            continue;
        }
        if !enabled_now {
            continue;
        }

        // Читаем пачками с каждого адаптера
        for ad in &guard.adapters {
            let ad_handle = ad.info.get_handle();
            loop {
                if ctrl.generation.load(Ordering::SeqCst) != generation {
                    break;
                }
                let mut read_req = EthMRequestMut::<BATCH_SIZE>::new(ad_handle);
                for buf in buffers.iter_mut() {
                    let _ = read_req.push(buf);
                }

                let read_count = match ndis.read_packets(&mut read_req) {
                    Ok(n) => n,
                    Err(_) => break,
                };
                if read_count == 0 {
                    break;
                }

                let mut send_adapter_idx = Vec::with_capacity(read_count);
                let mut send_mstcp_idx = Vec::with_capacity(read_count);

                for (i, buf) in buffers.iter().take(read_count).enumerate() {
                    let on_send = buf
                        .get_device_flags()
                        .contains(DirectionFlags::PACKET_FLAG_ON_SEND);

                    match classify_packet(
                        buf,
                        on_send,
                        &state,
                        &pending_tx,
                        ad_handle.0 as usize,
                        &log_throttle,
                        generation,
                    ) {
                        PacketDecision::PassThrough => {
                            if on_send {
                                send_adapter_idx.push(i);
                            } else {
                                send_mstcp_idx.push(i);
                            }
                        }
                        PacketDecision::Deferred => {
                            // Пакет ушёл в pending_tx на воркер, не пересылаем его прямо сейчас
                        }
                    }
                }

                if !send_adapter_idx.is_empty() {
                    let mut req = EthMRequest::<BATCH_SIZE>::new(ad_handle);
                    for &idx in &send_adapter_idx {
                        let _ = req.push(&buffers[idx]);
                    }
                    let _ = ndis.send_packets_to_adapter(&req);
                }

                if !send_mstcp_idx.is_empty() {
                    let mut req = EthMRequest::<BATCH_SIZE>::new(ad_handle);
                    for &idx in &send_mstcp_idx {
                        let _ = req.push(&buffers[idx]);
                    }
                    let _ = ndis.send_packets_to_mstcp(&req);
                }

                if read_count < BATCH_SIZE {
                    break;
                }
            }
        }
    }

    tcp_sender.store(None);
    udp_sender.store(None);
    if let Some(mut runtime) = udp_runtime.take() {
        runtime.stop();
    }
    if let Some(mut runtime) = tcp_runtime.take() {
        runtime.stop();
    }
    guard.set_tunnel_mode(false, &state);
    Ok(())
}

fn bypass_ipv4_packet(
    src: Ipv4Addr,
    dst: Ipv4Addr,
    src_port: u16,
    dst_port: u16,
    on_send: bool,
    is_dns: bool,
) -> bool {
    let remote = if on_send { dst } else { src };
    src.is_loopback()
        || dst.is_loopback()
        || remote.is_multicast()
        || remote.is_broadcast()
        || remote.is_unspecified()
        || src_port == 5353
        || dst_port == 5353
        || (!is_dns && is_bypass_ipv4(remote))
}

enum PacketDecision {
    PassThrough,
    Deferred,
}

fn classify_packet(
    buf: &IntermediateBuffer,
    on_send: bool,
    state: &AppState,
    pending_tx: &Sender<PendingPacket>,
    adapter_handle_raw: usize,
    log_throttle: &DashMap<(u32, IpAddr, u16), Instant>,
    generation: u64,
) -> PacketDecision {
    let data = buf.get_data();
    let normalized = if on_send && data.len() >= 34 && data[12..14] == [0x08, 0x00]
        && data[14] >> 4 == 4 && data[16..18] == [0, 0] && data[23] == 6
    {
        u16::try_from(data.len() - 14).ok().map(|length| {
            let mut copy = data.to_vec();
            copy[16..18].copy_from_slice(&length.to_be_bytes());
            copy
        })
    } else {
        None
    };
    let Ok(parsed) = SlicedPacket::from_ethernet(normalized.as_deref().unwrap_or(data)) else {
        return PacketDecision::PassThrough;
    };

    if let Some(NetSlice::Ipv6(ref ipv6)) = parsed.net {
        if !on_send {
            return PacketDecision::PassThrough;
        }
        let src = ipv6.header().source_addr();
        let dst = ipv6.header().destination_addr();
        if ipv6_bypass(src, dst) {
            return PacketDecision::PassThrough;
        }
        let (proto, local_port, remote_port, fin_or_rst) = match parsed.transport {
            Some(TransportSlice::Tcp(tcp)) => (
                Proto::Tcp,
                tcp.source_port(),
                tcp.destination_port(),
                tcp.fin() || tcp.rst(),
            ),
            Some(TransportSlice::Udp(udp)) => {
                (Proto::Udp, udp.source_port(), udp.destination_port(), false)
            }
            _ => return PacketDecision::PassThrough,
        };
        let local_ip = IpAddr::V6(src);
        let remote_ip = IpAddr::V6(dst);
        if let Some(owner) = state.process_table.lookup_port(proto, local_ip, local_port) {
            if fin_or_rst {
                state
                    .process_table
                    .invalidate_port(proto, local_ip, local_port);
            }
            if ipv6_should_drop(&owner) {
                log_ipv6_drop(&owner, remote_ip, remote_port, state, log_throttle);
                return PacketDecision::Deferred;
            }
            return PacketDecision::PassThrough;
        }
        let pending = PendingPacket {
            adapter_handle_raw,
            data: buf.get_data().to_vec(),
            proto,
            local_port,
            local_ip,
            remote_ip,
            remote_port,
            on_send,
            generation,
        };
        let _ = pending_tx.try_send(pending);
        return PacketDecision::Deferred;
    }
    let Some(NetSlice::Ipv4(ipv4)) = parsed.net else {
        return PacketDecision::PassThrough;
    };

    let src_ip = ipv4.header().source_addr();
    let dst_ip = ipv4.header().destination_addr();
    let (proto, src_port, dst_port, tcp_fin_or_rst) = match parsed.transport {
        Some(TransportSlice::Tcp(tcp)) => (
            Proto::Tcp,
            tcp.source_port(),
            tcp.destination_port(),
            tcp.fin() || tcp.rst(),
        ),
        Some(TransportSlice::Udp(udp)) => {
            (Proto::Udp, udp.source_port(), udp.destination_port(), false)
        }
        _ => return if on_send && ipv4.header().protocol().0 == 6 {
            PacketDecision::Deferred
        } else {
            PacketDecision::PassThrough
        },
    };

    let is_dns = proto == Proto::Udp
        && if on_send {
            dst_port == 53
        } else {
            src_port == 53
        };
    if bypass_ipv4_packet(src_ip, dst_ip, src_port, dst_port, on_send, is_dns) {
        return PacketDecision::PassThrough;
    }

    let (local_port, remote_ip, remote_port) = if on_send {
        (src_port, dst_ip, dst_port)
    } else {
        (dst_port, src_ip, src_port)
    };

    let local_ip = IpAddr::V4(if on_send { src_ip } else { dst_ip });
    let remote_ip = IpAddr::V4(remote_ip);
    if proto == Proto::Tcp {
        if !on_send {
            return PacketDecision::PassThrough;
        }
        if let Some(owner) = state.process_table.lookup_port(proto, local_ip, local_port) {
            if !owner_proxies_ip(&owner, remote_ip, state) {
                if tcp_fin_or_rst {
                    state.process_table.invalidate_port(proto, local_ip, local_port);
                }
                return PacketDecision::PassThrough;
            }
        }
    }
    if proto == Proto::Udp && !is_dns {
        if !on_send {
            return PacketDecision::PassThrough;
        }
        if let Some(owner) = state.process_table.lookup_port(proto, local_ip, local_port) {
            if !owner_proxies_ip(&owner, remote_ip, state) {
                return PacketDecision::PassThrough;
            }
        }
    }

    if tcp_fin_or_rst && proto != Proto::Tcp {
        return PacketDecision::PassThrough;
    }

    let pending = PendingPacket {
        adapter_handle_raw,
        data: buf.get_data().to_vec(),
        proto,
        local_port,
        local_ip,
        remote_ip,
        remote_port,
        on_send,
        generation,
    };

    if pending_tx.try_send(pending).is_err() {
        // An unclassified DNS query must not escape directly under load.
        return if on_send {
            PacketDecision::Deferred
        } else {
            PacketDecision::PassThrough
        };
    }

    PacketDecision::Deferred
}

fn ipv6_bypass(src: Ipv6Addr, dst: Ipv6Addr) -> bool {
    let exempt = |ip: Ipv6Addr| ip.is_loopback() || ip.is_unicast_link_local() || ip.is_multicast();
    exempt(src) || exempt(dst)
}

fn ipv6_should_drop(owner: &PortOwner) -> bool {
    owner.action == RuleAction::Proxy && !owner.is_mihomo && owner.domains.is_empty()
}

fn owner_proxies_ip(owner: &PortOwner, ip: IpAddr, state: &AppState) -> bool {
    if owner.is_mihomo || owner.action != RuleAction::Proxy {
        return false;
    }
    if owner.domains.is_empty() {
        return true;
    }
    match ip {
        IpAddr::V4(ip) => state.domain_ip_cache.matches(ip, &owner.domains, Instant::now()),
        IpAddr::V6(_) => false,
    }
}

fn owner_proxies_domain(owner: &PortOwner, domain: &str) -> bool {
    !owner.is_mihomo && owner.action == RuleAction::Proxy
        && (owner.domains.is_empty() || owner.domains.iter().any(|pattern| proxy_common::rules::domain_matches(pattern, domain)))
}

fn log_ipv6_drop(
    owner: &PortOwner,
    remote_ip: IpAddr,
    remote_port: u16,
    state: &AppState,
    throttle: &DashMap<(u32, IpAddr, u16), Instant>,
) {
    let key = (owner.pid, remote_ip, remote_port);
    if throttle
        .get(&key)
        .is_some_and(|ts| ts.elapsed() < Duration::from_secs(2))
    {
        return;
    }
    throttle.insert(key, Instant::now());
    state.log(
        LogLevel::Info,
        LogCategory::Interceptor,
        Some(owner.pid),
        Some(owner.exe_name.clone()),
        Some("IPv6 DROP".into()),
        format!(
            "IPv6 {} ({}) -> [{remote_ip}]:{remote_port}",
            owner.exe_name, owner.pid
        ),
    );
}

fn log_if_proxy(
    owner: &PortOwner,
    remote_ip: IpAddr,
    remote_port: u16,
    state: &AppState,
    log_throttle: &DashMap<(u32, IpAddr, u16), Instant>,
) {
    if owner.action != RuleAction::Proxy || owner.is_mihomo {
        return;
    }

    let key = (owner.pid, remote_ip, remote_port);
    let should_log = match log_throttle.get(&key) {
        Some(ts) => ts.elapsed() >= Duration::from_secs(2),
        None => true,
    };
    if should_log {
        log_throttle.insert(key, Instant::now());
        state.log(
            LogLevel::Info,
            LogCategory::Interceptor,
            Some(owner.pid),
            Some(owner.exe_name.clone()),
            Some("PROXY".into()),
            format!("[{}/{}] [TCP] [{remote_ip}:{remote_port}] -> PROXY (socks5)", owner.exe_name, owner.pid),
        );
    }
}

fn run_pending_worker(
    state: Arc<AppState>,
    ndis: Arc<SharedNdisapi>,
    pending_rx: Receiver<PendingPacket>,
    log_throttle: Arc<DashMap<(u32, IpAddr, u16), Instant>>,
    dns_tx: Sender<(PendingPacket, Option<PortOwner>)>,
    ctrl: Arc<InterceptorController>,
    tcp_sender: Arc<ArcSwapOption<Sender<InboundTcpPacket>>>,
    udp_sender: Arc<ArcSwapOption<tokio::sync::mpsc::Sender<InboundUdpPacket>>>,
) {
    let reinject_current = |pkt: &PendingPacket| {
        let _guard = ctrl.dispatch_lock.lock().unwrap_or_else(|e| e.into_inner());
        if ctrl.enabled.load(Ordering::SeqCst)
            && ctrl.generation.load(Ordering::SeqCst) == pkt.generation {
            reinject_packet(&ndis, pkt, &pkt.data, pkt.on_send);
        }
    };
    while let Ok(first) = pending_rx.recv() {
        let mut batch = vec![first];
        while batch.len() < 64 {
            match pending_rx.try_recv() {
                Ok(p) => batch.push(p),
                Err(_) => break,
            }
        }

        for pkt in batch {
            if !ctrl.enabled.load(Ordering::SeqCst) || ctrl.generation.load(Ordering::SeqCst) != pkt.generation {
                continue;
            }
            let _config_guard = state.config_update_lock.lock().unwrap_or_else(|e| e.into_inner());
            let cfg = state.config.load();
            let mihomo_pid = state.mihomo.snapshot().pid;
            let owner = if let Some(found) =
                state
                    .process_table
                    .lookup_port(pkt.proto, pkt.local_ip, pkt.local_port)
            {
                Some(found)
            } else {
                state.process_table.refresh_and_resolve(
                    pkt.proto,
                    pkt.local_ip,
                    pkt.local_port,
                    &cfg,
                    mihomo_pid,
                )
            };

            if pkt.local_ip.is_ipv6() {
                if let Some(owner) = &owner {
                    if ipv6_should_drop(owner) {
                        log_ipv6_drop(owner, pkt.remote_ip, pkt.remote_port, &state, &log_throttle);
                        continue;
                    }
                    reinject_current(&pkt);
                }
                continue;
            }

            if pkt.proto == Proto::Udp && pkt.remote_port == 53 {
                match dns_tx.try_send((pkt, owner)) {
                    Ok(()) => continue,
                    Err(e) => {
                        let (pkt, owner) = e.into_inner();
                        if !pkt.on_send
                            || owner.as_ref().is_some_and(|o| {
                                !is_dns_service(o) && o.action == RuleAction::Direct
                            })
                        {
                            reinject_current(&pkt);
                        }
                        continue;
                    }
                }
            }

            if pkt.proto == Proto::Tcp {
                let _lock = ctrl.dispatch_lock.lock().unwrap_or_else(|e| e.into_inner());
                if !ctrl.enabled.load(Ordering::SeqCst) || ctrl.generation.load(Ordering::SeqCst) != pkt.generation {
                    continue;
                }
                match owner.as_ref() {
                    Some(o) if owner_proxies_ip(o, pkt.remote_ip, &state) => {
                        if SlicedPacket::from_ethernet(&pkt.data).ok().and_then(|p| match p.transport {
                            Some(TransportSlice::Tcp(tcp)) => Some(tcp.syn() && !tcp.ack()),
                            _ => None,
                        }).unwrap_or(false) {
                            log_if_proxy(o, pkt.remote_ip, pkt.remote_port, &state, &log_throttle);
                        }
                        if pkt.on_send {
                            if let (Some(sender), Some(packet)) = (tcp_sender.load_full(), tcp_inbound(&pkt, o.socks_port)) {
                                if sender.try_send(packet).is_err() {
                                    tracing::warn!("TCP proxy queue unavailable; packet dropped");
                                }
                            }
                        }
                    }
                    Some(_) => reinject_packet(&ndis, &pkt, &pkt.data, pkt.on_send),
                    None => { /* Unknown TCP ownership must not leak. */ }
                }
                continue;
            }
            let _lock = ctrl.dispatch_lock.lock().unwrap_or_else(|e| e.into_inner());
            if !ctrl.enabled.load(Ordering::SeqCst) || ctrl.generation.load(Ordering::SeqCst) != pkt.generation {
                continue;
            }
            match owner.as_ref() {
                Some(o) if owner_proxies_ip(o, pkt.remote_ip, &state) => {
                    if pkt.on_send {
                        if let (Some(sender), Some(packet)) = (udp_sender.load_full(), udp_inbound(&pkt, o)) {
                            if sender.try_send(packet).is_err() {
                                tracing::warn!("UDP proxy queue unavailable; packet dropped");
                            }
                        }
                    } else {
                        reinject_packet(&ndis, &pkt, &pkt.data, false);
                    }
                }
                Some(_) => reinject_packet(&ndis, &pkt, &pkt.data, pkt.on_send),
                None => { /* Unknown UDP ownership must not leak. */ }
            }
        }
    }
}

fn is_dns_service(owner: &PortOwner) -> bool {
    owner.exe_name.eq_ignore_ascii_case("svchost.exe")
        || owner.exe_name.eq_ignore_ascii_case("dnscache")
}

fn select_dns_owner(owners: impl IntoIterator<Item = PortOwner>, domain: &str) -> Option<(PortOwner, bool)> {
    let mut selected = None;
    let mut direct = false;
    let mut proxy = false;
    for mut owner in owners {
        if owner.is_mihomo {
            continue;
        }
        if !owner_proxies_domain(&owner, domain) {
            owner.action = RuleAction::Direct;
        }
        match owner.action {
            RuleAction::Proxy => {
                proxy = true;
                selected = Some(owner);
            }
            RuleAction::Direct => {
                direct = true;
                if !proxy {
                    selected = Some(owner);
                }
            }
        }
    }
    selected.map(|owner| (owner, direct && proxy))
}

fn dns_owner_action(owner: Option<&PortOwner>) -> Option<RuleAction> {
    let owner = owner?;
    if owner.is_mihomo || is_dns_service(owner) {
        return None;
    }
    Some(owner.action)
}

fn resolve_dns_initiator(
    state: &AppState,
    info: &dns::DnsQueryInfo,
    socket_owner: &PortOwner,
) -> (PortOwner, &'static str, u128) {
    if !is_dns_service(socket_owner) {
        return (socket_owner.clone(), "direct_pid", 0);
    }
    let started = Instant::now();
    let lookup = || {
        let _guard = state.config_update_lock.lock().unwrap_or_else(|e| e.into_inner());
        let config = state.config.load();
        let mihomo_pid = state.mihomo.snapshot().pid;
        select_dns_owner(
            state
                .dns_correlator
                .matching(&info.domain, info.qtype_u16, Duration::from_secs(2))
                .into_iter()
                .filter_map(|event| {
                    state
                        .process_table
                        .classify_event_pid(event.pid, &config, mihomo_pid)
                }),
            &info.domain,
        )
    };
    if let Some((owner, coalesced)) = lookup() {
        return (
            owner,
            if coalesced {
                "coalesced->PROXY"
            } else {
                "etw_hit"
            },
            0,
        );
    }
    let _ = state.dns_correlator.flush_rate_limited();
    while started.elapsed() < Duration::from_millis(80) {
        std::thread::sleep(Duration::from_millis(5));
        if let Some((owner, coalesced)) = lookup() {
            return (
                owner,
                if coalesced {
                    "coalesced->PROXY"
                } else {
                    "etw_flush"
                },
                started.elapsed().as_millis(),
            );
        }
    }
    let mut fallback = socket_owner.clone();
    fallback.action = RuleAction::Direct;
    (fallback, "fallback", started.elapsed().as_millis())
}

fn run_dns_worker(
    state: Arc<AppState>,
    ndis: Arc<SharedNdisapi>,
    rx: Receiver<(PendingPacket, Option<PortOwner>)>,
    ctrl: Arc<InterceptorController>,
) {
    let reinject_packet = |ndis: &SharedNdisapi, pkt: &PendingPacket, data: &[u8], on_send: bool| {
        let _guard = ctrl.dispatch_lock.lock().unwrap_or_else(|e| e.into_inner());
        if ctrl.enabled.load(Ordering::SeqCst)
            && ctrl.generation.load(Ordering::SeqCst) == pkt.generation {
            inject_frame(ndis, pkt.adapter_handle_raw, data, on_send);
        }
    };
    use hickory_proto::op::{Message, MessageType, ResponseCode};
    use hickory_proto::rr::RecordType;
    let cache = dns::DnsCache::new(state.config.load().dns.cache_max_entries);
    while let Ok((pkt, owner)) = rx.recv() {
        if !state.enabled.load(Ordering::Relaxed) {
            reinject_packet(&ndis, &pkt, &pkt.data, pkt.on_send);
            continue;
        }
        if owner.as_ref().is_some_and(|o| o.is_mihomo) {
            reinject_packet(&ndis, &pkt, &pkt.data, pkt.on_send);
            continue;
        }
        if pkt.on_send && owner.is_none() {
            continue;
        }
        let Some(layout) = dns::parse_udp_dns_frame(&pkt.data) else {
            if !pkt.on_send || dns_owner_action(owner.as_ref()) != Some(RuleAction::Proxy) {
                reinject_packet(&ndis, &pkt, &pkt.data, pkt.on_send);
            }
            continue;
        };
        let Some(payload) = layout.payload(&pkt.data) else {
            continue;
        };
        if !pkt.on_send {
            if let Ok(message) = Message::from_vec(payload) {
                if message.metadata.message_type == MessageType::Response {
                    if let Some(key) = dns::CacheKey::from_message(&message) {
                        if state.config.load().rules.entries.iter().any(|rule| {
                            rule.action == RuleAction::Proxy && rule.domains.iter().any(|pattern| proxy_common::rules::domain_matches(pattern, &key.domain))
                        }) {
                            state.domain_ip_cache.insert_from_message(&key.domain, &message, Instant::now());
                        }
                        cache.insert(RuleAction::Direct, key, message, Instant::now());
                    }
                    let mut data = pkt.data.clone();
                    if dns::patch_ttl_to_one_and_recalc(&mut data) {
                        reinject_packet(&ndis, &pkt, &data, false);
                        continue;
                    }
                }
            }
            reinject_packet(&ndis, &pkt, &pkt.data, false);
            continue;
        }
        let Some(info) = dns::parse_query(payload) else {
            if dns_owner_action(owner.as_ref()) != Some(RuleAction::Proxy) {
                reinject_packet(&ndis, &pkt, &pkt.data, true);
            }
            continue;
        };
        let Some(socket_owner) = owner.as_ref() else {
            continue;
        };
        let (initiator, source, flush_ms) = resolve_dns_initiator(&state, &info, socket_owner);
        if !owner_proxies_domain(&initiator, &info.domain) {
            state.log(if source == "fallback" { LogLevel::Warn } else { LogLevel::Info }, LogCategory::Dns,
                Some(initiator.pid), Some(initiator.exe_name.clone()), Some("DIRECT".into()),
                format!("[{}/{}] [DNS {}] [{}] -> DIRECT (source: {}, flush_ms: {}, cache_hit: false, ips: [])", initiator.exe_name, initiator.pid, info.qtype_name, info.domain, source, flush_ms));
            reinject_packet(&ndis, &pkt, &pkt.data, true);
            continue;
        }
        cache.set_max_entries(state.config.load().dns.cache_max_entries);
        let port = initiator.socks_port.or_else(|| state.mihomo.snapshot().socks_port);
        let mut cache_hit = false;
        let response = if info.qtype == RecordType::AAAA || info.qtype == RecordType::HTTPS {
            dns::build_empty_response(&info, ResponseCode::NoError)
        } else if let Some(message) =
            port.and_then(|port| cache.get_proxy(port, &info.cache_key(), Instant::now()))
        {
            cache_hit = true;
            state.domain_ip_cache.insert_from_message(&info.domain, &message, Instant::now());
            dns::build_response_from_cache(&info, &message)
        } else {
            let resolve = || -> anyhow::Result<Vec<u8>> {
                let port = port.ok_or_else(|| anyhow::anyhow!("Mihomo SOCKS unavailable"))?;
                let query = dns::build_upstream_query(payload)?;
                let bytes = dns::resolve_via_socks5_tcp(
                    port,
                    state.config.load().dns.proxy_upstream,
                    &query,
                )?;
                let message = Message::from_vec(&bytes)?;
                if message.metadata.message_type != MessageType::Response
                    || message.metadata.id != info.id
                    || dns::CacheKey::from_message(&message) != Some(info.cache_key())
                {
                    anyhow::bail!("DNS upstream response does not match query");
                }
                state.domain_ip_cache.insert_from_message(&info.domain, &message, Instant::now());
                cache.insert_proxy(
                    port,
                    info.cache_key(),
                    message.clone(),
                    Instant::now(),
                );
                dns::build_response_from_upstream(&info, &message)
            };
            resolve().or_else(|_| dns::build_empty_response(&info, ResponseCode::ServFail))
        };
        let ips = response
            .as_ref()
            .ok()
            .and_then(|bytes| Message::from_vec(bytes).ok())
            .map(|message| dns::extract_answer_ips(&message))
            .unwrap_or_default();
        state.log(LogLevel::Info, LogCategory::Dns, Some(initiator.pid), Some(initiator.exe_name.clone()), Some("PROXY".into()),
            format!("[{}/{}] [DNS {}] [{}] -> PROXY (source: {}, flush_ms: {}, cache_hit: {}, ips: {:?})", initiator.exe_name, initiator.pid, info.qtype_name, info.domain, source, flush_ms, cache_hit, ips));
        if let Ok(frame) =
            response.and_then(|response| dns::build_dns_response_frame(&pkt.data, &response))
        {
            reinject_packet(&ndis, &pkt, &frame, false);
        }
    }
}

#[cfg(test)]
mod dns_attribution_tests {
    use super::*;
    fn owner(pid: u32, action: RuleAction) -> PortOwner {
        PortOwner {
            pid,
            exe_name: format!("{pid}.exe"),
            action,
            socks_port: None,
            domains: Vec::new(),
            is_mihomo: false,
            last_seen: Instant::now(),
        }
    }
    #[test]
    fn adapter_selection_matches_exact_name_or_guid_only() {
        let name = r"\Device\{AABB-1234}";
        assert!(adapter_selected(name, &[]));
        assert!(adapter_selected(name, &[r"\device\{aabb-1234}".into()]));
        assert!(adapter_selected(name, &["{aabb-1234}".into()]));
        assert!(!adapter_selected(name, &["aabb".into()]));
        assert!(!adapter_selected(name, &["{other}".into()]));
    }

    #[test]
    fn ipv6_bypass_and_owner_decisions() {
        let public: Ipv6Addr = "2001:4860:4860::8888".parse().unwrap();
        let local: Ipv6Addr = "2001:db8::1".parse().unwrap();
        assert!(!ipv6_bypass(local, public));
        assert!(ipv6_bypass(Ipv6Addr::LOCALHOST, public));
        assert!(ipv6_bypass(local, "fe80::1".parse().unwrap()));
        assert!(ipv6_bypass(local, "ff02::1".parse().unwrap()));
        let mut proxy = owner(1, RuleAction::Proxy);
        assert!(ipv6_should_drop(&proxy));
        proxy.is_mihomo = true;
        assert!(!ipv6_should_drop(&proxy));
        assert!(!ipv6_should_drop(&owner(2, RuleAction::Direct)));
    }

    #[test]
    fn bypass_checks_remote_address_and_preserves_router_dns() {
        let local = Ipv4Addr::new(192, 168, 1, 10);
        let public = Ipv4Addr::new(8, 8, 8, 8);
        let router = Ipv4Addr::new(192, 168, 1, 1);
        assert!(!bypass_ipv4_packet(local, public, 40000, 443, true, false));
        assert!(!bypass_ipv4_packet(public, local, 443, 40000, false, false));
        assert!(bypass_ipv4_packet(local, router, 40000, 443, true, false));
        assert!(!bypass_ipv4_packet(local, router, 40000, 53, true, true));
        assert!(bypass_ipv4_packet(
            Ipv4Addr::LOCALHOST,
            public,
            40000,
            443,
            true,
            false
        ));
    }

    #[test]
    fn tcp_frame_metadata_and_vlan_rejection() {
        let mut data = vec![0u8; 34];
        data[..6].copy_from_slice(&[1, 2, 3, 4, 5, 6]);
        data[6..12].copy_from_slice(&[7, 8, 9, 10, 11, 12]);
        data[12..14].copy_from_slice(&[0x08, 0x00]);
        let mut pkt = PendingPacket {
            adapter_handle_raw: 123, data, proto: Proto::Tcp, local_port: 1,
            local_ip: IpAddr::V4(Ipv4Addr::LOCALHOST), remote_ip: IpAddr::V4(Ipv4Addr::LOCALHOST),
            remote_port: 2, on_send: true, generation: 0,
        };
        let inbound = tcp_inbound(&pkt, None).unwrap();
        assert_eq!(inbound.meta.adapter_idx, 123);
        assert_eq!(inbound.meta.source_mac, [7, 8, 9, 10, 11, 12]);
        assert_eq!(inbound.meta.destination_mac, [1, 2, 3, 4, 5, 6]);
        assert_eq!(inbound.ipv4_bytes.len(), 20);
        pkt.data[12..14].copy_from_slice(&[0x81, 0x00]);
        assert!(tcp_inbound(&pkt, None).is_none());
    }

    #[test]
    fn pack_frame_preserves_data_and_rejects_oversized() {
        for (len, on_send) in [(100, false), (1514, true)] {
            let data: Vec<u8> = (0..len).map(|n| n as u8).collect();
            let buf = pack_frame(&data, on_send).unwrap_or_else(|_| panic!("frame rejected"));
            assert_eq!(buf.get_length() as usize, len);
            assert_eq!(buf.get_data(), data);
            assert_eq!(buf.get_device_flags(), if on_send {
                DirectionFlags::PACKET_FLAG_ON_SEND
            } else {
                DirectionFlags::PACKET_FLAG_ON_RECEIVE
            });
        }
        let capacity = IntermediateBuffer::new().buffer.0.len();
        let max_frame = vec![0x5a; capacity];
        let buf = pack_frame(&max_frame, false).unwrap_or_else(|_| panic!("maximum frame rejected"));
        assert_eq!(buf.get_data(), max_frame);
        assert!(matches!(pack_frame(&vec![0; capacity + 1], false), Err(max_len) if max_len == capacity));
    }

    #[test]
    fn coalescing_uses_effective_domain_action() {
        let mut unmatched = owner(1, RuleAction::Proxy);
        unmatched.domains = vec!["other.example".into()];
        let mut matched = owner(2, RuleAction::Proxy);
        matched.domains = vec!["example.com".into()];
        let (selected, coalesced) = select_dns_owner(vec![unmatched.clone(), matched], "www.example.com").unwrap();
        assert_eq!(selected.pid, 2);
        assert!(coalesced);
        let (selected, coalesced) = select_dns_owner(vec![unmatched], "www.example.com").unwrap();
        assert_eq!(selected.action, RuleAction::Direct);
        assert!(!coalesced);
    }

    #[test]
    fn coalescing_selects_proxy_regardless_of_order() {
        for owners in [
            vec![owner(1, RuleAction::Direct), owner(2, RuleAction::Proxy)],
            vec![owner(2, RuleAction::Proxy), owner(1, RuleAction::Direct)],
        ] {
            let (result, coalesced) = select_dns_owner(owners, "example.com").unwrap();
            assert_eq!(result.pid, 2);
            assert!(coalesced);
        }
    }
}

fn tcp_inbound(pkt: &PendingPacket, socks_port: Option<u16>) -> Option<InboundTcpPacket> {
    let data = &pkt.data;
    if data.len() < 14 || data[12..14] != [0x08, 0x00] {
        return None;
    }
    let mut destination_mac = [0; 6];
    let mut source_mac = [0; 6];
    destination_mac.copy_from_slice(&data[..6]);
    source_mac.copy_from_slice(&data[6..12]);
    Some(InboundTcpPacket {
        ipv4_bytes: data[14..].to_vec(),
        meta: FrameMeta { adapter_idx: pkt.adapter_handle_raw, source_mac, destination_mac },
        socks_port,
    })
}

fn udp_inbound(pkt: &PendingPacket, owner: &PortOwner) -> Option<InboundUdpPacket> {
    let tcp = tcp_inbound(pkt, owner.socks_port)?;
    Some(InboundUdpPacket { frame: tcp.ipv4_bytes, meta: tcp.meta, pid: owner.pid, exe_name: owner.exe_name.clone(), socks_port: owner.socks_port })
}

fn reinject_packet(ndis: &SharedNdisapi, pkt: &PendingPacket, data: &[u8], on_send: bool) {
    inject_frame(ndis, pkt.adapter_handle_raw, data, on_send);
}

fn pack_frame(data: &[u8], on_send: bool) -> std::result::Result<IntermediateBuffer, usize> {
    let mut ibuf = IntermediateBuffer::new();
    let max_len = ibuf.buffer.0.len();
    if data.len() > max_len {
        return Err(max_len);
    }
    ibuf.device_flags = if on_send {
        DirectionFlags::PACKET_FLAG_ON_SEND
    } else {
        DirectionFlags::PACKET_FLAG_ON_RECEIVE
    };
    ibuf.set_length(data.len() as u32);
    ibuf.get_data_mut().copy_from_slice(data);
    Ok(ibuf)
}

fn inject_frame(ndis: &SharedNdisapi, adapter_handle_raw: usize, data: &[u8], on_send: bool) {
    let ibuf = match pack_frame(data, on_send) {
        Ok(ibuf) => ibuf,
        Err(max_len) => {
            tracing::warn!(frame_len = data.len(), max_len, "Dropping oversized Ethernet frame");
            return;
        }
    };
    let ad_handle = unsafe { std::mem::transmute(adapter_handle_raw) };
    let mut req = EthMRequest::<1>::new(ad_handle);
    let _ = req.push(&ibuf);
    if on_send {
        let _ = ndis.send_packets_to_adapter(&req);
    } else {
        let _ = ndis.send_packets_to_mstcp(&req);
    }
}

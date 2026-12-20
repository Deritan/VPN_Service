use dashmap::DashMap;
use proxy_common::config::{AppConfig, RuleAction, RuleKind};
use std::collections::HashMap;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::path::PathBuf;
use std::time::{Duration, Instant};
use windows::Win32::Foundation::{CloseHandle, FILETIME, HANDLE};
use windows::Win32::NetworkManagement::IpHelper::{
    GetExtendedTcpTable, GetExtendedUdpTable, MIB_TCP6ROW_OWNER_PID, MIB_TCP6TABLE_OWNER_PID,
    MIB_TCPROW_OWNER_PID, MIB_TCPTABLE_OWNER_PID, MIB_UDP6ROW_OWNER_PID, MIB_UDP6TABLE_OWNER_PID,
    MIB_UDPROW_OWNER_PID, MIB_UDPTABLE_OWNER_PID, TCP_TABLE_OWNER_PID_ALL, UDP_TABLE_OWNER_PID,
};
use windows::Win32::Networking::WinSock::{AF_INET, AF_INET6};
use windows::Win32::System::Diagnostics::ToolHelp::{
    CreateToolhelp32Snapshot, PROCESSENTRY32W, Process32FirstW, Process32NextW, TH32CS_SNAPPROCESS,
};
use windows::Win32::System::Threading::{
    GetProcessTimes, OpenProcess, PROCESS_NAME_FORMAT, PROCESS_QUERY_LIMITED_INFORMATION,
    QueryFullProcessImageNameW,
};
use windows::core::PWSTR;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Proto {
    Tcp,
    Udp,
}

#[derive(Debug, Clone)]
pub struct PortOwner {
    pub pid: u32,
    pub exe_name: String,
    pub action: RuleAction,
    pub socks_port: Option<u16>,
    pub domains: Vec<String>,
    pub is_mihomo: bool,
    pub last_seen: Instant,
}

#[derive(Debug, Clone)]
struct ProcMeta {
    parent_pid: u32,
    creation_time: u64,
    exe_path: Option<PathBuf>,
    exe_name: String,
}

struct HandleGuard(HANDLE);
impl Drop for HandleGuard {
    fn drop(&mut self) {
        if !self.0.is_invalid() {
            unsafe {
                let _ = CloseHandle(self.0);
            }
        }
    }
}

pub struct ProcessTable {
    ports: DashMap<(Proto, IpAddr, u16), PortOwner>,
    proc_cache: DashMap<u32, (ProcMeta, Instant)>,
}

impl Default for ProcessTable {
    fn default() -> Self {
        Self::new()
    }
}

impl ProcessTable {
    pub fn new() -> Self {
        Self {
            ports: DashMap::with_capacity(4096),
            proc_cache: DashMap::with_capacity(512),
        }
    }

    pub fn invalidate_rules_cache(&self) {
        self.ports.clear();
        self.proc_cache.clear();
    }

    pub fn list_running_processes(&self, config: &AppConfig, mihomo_pid: Option<u32>) -> Vec<proxy_common::ipc::RunningProcess> {
        let snapshot = take_process_snapshot();
        let mut processes: Vec<_> = snapshot.iter().filter_map(|(&pid, (_, exe_name))| {
            let owner = self.classify_pid(pid, &snapshot, config, mihomo_pid);
            if owner.is_mihomo { return None; }
            let (path, _) = query_process_image_and_time(pid);
            Some(proxy_common::ipc::RunningProcess {
                sample_pid: pid,
                exe_name: exe_name.clone(),
                exe_path: path.map(|p| p.to_string_lossy().into_owned()),
                is_proxied: owner.action == RuleAction::Proxy,
            })
        }).collect();
        normalize_process_list(&mut processes);
        processes
    }

    pub fn lookup_port(
        &self,
        proto: Proto,
        local_addr: IpAddr,
        local_port: u16,
    ) -> Option<PortOwner> {
        for addr in port_candidates(proto, local_addr).into_iter().flatten() {
            if let Some(mut entry) = self.ports.get_mut(&(proto, addr, local_port)) {
                entry.last_seen = Instant::now();
                return Some(entry.clone());
            }
        }
        None
    }

    pub fn invalidate_port(&self, proto: Proto, local_addr: IpAddr, local_port: u16) {
        for addr in port_candidates(proto, local_addr).into_iter().flatten() {
            if self.ports.remove(&(proto, addr, local_port)).is_some() {
                break;
            }
        }
    }

    pub fn cleanup_stale(&self, tcp_idle: Duration, udp_idle: Duration) {
        let now = Instant::now();
        self.ports.retain(|(proto, _, _), v| {
            let limit = match proto {
                Proto::Tcp => tcp_idle,
                Proto::Udp => udp_idle,
            };
            now.duration_since(v.last_seen) < limit
        });

        self.proc_cache
            .retain(|_, (_, ts)| now.duration_since(*ts) < Duration::from_secs(30));
    }

    /// Обновляет таблицу портов из IpHelper и разрешает конкретный порт (вызывается только из воркера, не из NDISAPI-потока).
    pub fn refresh_and_resolve(
        &self,
        proto: Proto,
        local_addr: IpAddr,
        local_port: u16,
        config: &AppConfig,
        mihomo_pid: Option<u32>,
    ) -> Option<PortOwner> {
        let snapshot = take_process_snapshot();

        match proto {
            Proto::Tcp => {
                for (addr, port, pid) in read_tcp_ports() {
                    if pid == 0 {
                        continue;
                    }
                    let owner = self.classify_pid(pid, &snapshot, config, mihomo_pid);
                    self.ports.insert((Proto::Tcp, addr, port), owner);
                }
            }
            Proto::Udp => {
                for (addr, port, pid) in read_udp_ports() {
                    if pid == 0 {
                        continue;
                    }
                    let owner = self.classify_pid(pid, &snapshot, config, mihomo_pid);
                    self.ports.insert((Proto::Udp, addr, port), owner);
                }
            }
        }

        self.lookup_port(proto, local_addr, local_port)
    }

    pub fn classify_event_pid(
        &self,
        pid: u32,
        config: &AppConfig,
        mihomo_pid: Option<u32>,
    ) -> Option<PortOwner> {
        let snapshot = take_process_snapshot();
        if !snapshot.contains_key(&pid) {
            return None;
        }
        Some(self.classify_pid(pid, &snapshot, config, mihomo_pid))
    }

    fn classify_pid(
        &self,
        pid: u32,
        snapshot: &HashMap<u32, (u32, String)>,
        config: &AppConfig,
        mihomo_pid: Option<u32>,
    ) -> PortOwner {
        let now = Instant::now();
        let meta = self.get_or_query_proc(pid, snapshot);
        let exe_name = meta.exe_name.clone();

        // 1. Loop prevention: сам mihomo.exe и его дочерние процессы всегда DIRECT
        if is_descendant_of(pid, mihomo_pid, snapshot, &|p| {
            self.get_proc_creation_time(p)
        }) {
            return PortOwner {
                pid,
                exe_name,
                action: RuleAction::Direct,
                socks_port: None,
                domains: Vec::new(),
                is_mihomo: true,
                last_seen: now,
            };
        }

        // 2. Проверяем правила для самого процесса
        if let Some(rule) = match_rules(&meta, config) {
            return PortOwner {
                pid,
                exe_name,
                action: rule.action,
                socks_port: rule.socks_port,
                domains: rule.domains.clone(),
                is_mihomo: false,
                last_seen: now,
            };
        }

        // 3. Наследование от родительского процесса (с проверкой CreationTime против PID reuse)
        if config.rules.inherit_children {
            let mut cur_pid = meta.parent_pid;
            let mut cur_ctime = meta.creation_time;
            let mut depth = 0;

            while cur_pid > 4 && depth < 8 {
                let parent_meta = self.get_or_query_proc(cur_pid, snapshot);
                // Если родитель был создан ПОЗЖЕ потомка — PID переиспользован ОС, прерываем цепочку
                if parent_meta.creation_time > 0
                    && cur_ctime > 0
                    && parent_meta.creation_time > cur_ctime
                {
                    break;
                }

                if let Some(rule) = match_rules(&parent_meta, config) {
                    return PortOwner {
                        pid,
                        exe_name,
                        action: rule.action,
                        socks_port: rule.socks_port,
                        domains: rule.domains.clone(),
                        is_mihomo: false,
                        last_seen: now,
                    };
                }

                if parent_meta.parent_pid == cur_pid || parent_meta.parent_pid == 0 {
                    break;
                }
                cur_pid = parent_meta.parent_pid;
                cur_ctime = parent_meta.creation_time;
                depth += 1;
            }
        }

        PortOwner {
            pid,
            exe_name,
            action: RuleAction::Direct,
            socks_port: None,
            domains: Vec::new(),
            is_mihomo: false,
            last_seen: now,
        }
    }

    fn get_proc_creation_time(&self, pid: u32) -> u64 {
        if let Some(entry) = self.proc_cache.get(&pid) {
            return entry.0.creation_time;
        }
        query_process_times(pid).unwrap_or(0)
    }

    fn get_or_query_proc(&self, pid: u32, snapshot: &HashMap<u32, (u32, String)>) -> ProcMeta {
        if let Some(entry) = self.proc_cache.get(&pid) {
            return entry.0.clone();
        }

        let (parent_pid, snap_name) = snapshot
            .get(&pid)
            .cloned()
            .unwrap_or((0, format!("pid:{pid}")));

        let (exe_path, creation_time) = query_process_image_and_time(pid);
        let exe_name = exe_path
            .as_ref()
            .and_then(|p| p.file_name())
            .map(|n| n.to_string_lossy().to_lowercase())
            .unwrap_or_else(|| snap_name.to_lowercase());

        let meta = ProcMeta {
            parent_pid,
            creation_time,
            exe_path,
            exe_name,
        };
        self.proc_cache.insert(pid, (meta.clone(), Instant::now()));
        meta
    }
}

fn normalize_process_list(processes: &mut Vec<proxy_common::ipc::RunningProcess>) {
    processes.retain(|p| {
        p.sample_pid > 4
            && !p.exe_name.trim().is_empty()
            && !p.exe_name.eq_ignore_ascii_case("mihomo.exe")
            && p.exe_path.as_deref().is_some_and(|path| !path.trim().is_empty())
    });
    processes.sort_by_key(|p| (p.exe_name.to_lowercase(), p.exe_path.as_deref().unwrap_or("").to_lowercase(), p.sample_pid));
    processes.dedup_by(|a, b| {
        let same = a.exe_name.eq_ignore_ascii_case(&b.exe_name)
            && a.exe_path.as_deref().unwrap_or("").eq_ignore_ascii_case(b.exe_path.as_deref().unwrap_or(""));
        if same {
            b.is_proxied |= a.is_proxied;
        }
        same
    });
}

fn port_candidates(proto: Proto, local_addr: IpAddr) -> [Option<IpAddr>; 3] {
    let wildcard = match local_addr {
        IpAddr::V4(_) => IpAddr::V4(Ipv4Addr::UNSPECIFIED),
        IpAddr::V6(_) => IpAddr::V6(Ipv6Addr::UNSPECIFIED),
    };
    [
        Some(local_addr),
        Some(wildcard),
        (proto == Proto::Udp && local_addr.is_ipv4()).then_some(IpAddr::V6(Ipv6Addr::UNSPECIFIED)),
    ]
}

fn is_descendant_of(
    pid: u32,
    ancestor_pid: Option<u32>,
    snapshot: &HashMap<u32, (u32, String)>,
    get_ctime: &dyn Fn(u32) -> u64,
) -> bool {
    let Some(target) = ancestor_pid else {
        return false;
    };
    if pid == target {
        return true;
    }

    let target_ctime = get_ctime(target);
    let mut cur = pid;
    let mut depth = 0;

    while cur > 4 && depth < 10 {
        let Some((ppid, _)) = snapshot.get(&cur) else {
            break;
        };
        if *ppid == target {
            let child_ctime = get_ctime(cur);
            if target_ctime == 0 || child_ctime == 0 || target_ctime <= child_ctime {
                return true;
            }
            return false;
        }
        if *ppid == 0 || *ppid == cur {
            break;
        }
        cur = *ppid;
        depth += 1;
    }
    false
}

fn match_rules<'a>(meta: &ProcMeta, config: &'a AppConfig) -> Option<&'a proxy_common::config::RuleEntry> {
    let full_path_lower = meta
        .exe_path
        .as_ref()
        .map(|p| p.to_string_lossy().to_lowercase());

    for entry in &config.rules.entries {
        let pattern = entry.pattern.trim().to_lowercase();
        if pattern.is_empty() {
            continue;
        }
        let matched = match entry.kind {
            RuleKind::ExeName => meta.exe_name == pattern,
            RuleKind::ExePath => full_path_lower.as_deref().is_some_and(|p| p == pattern),
            RuleKind::Folder => {
                let norm = pattern.trim_end_matches('\\');
                full_path_lower.as_deref().is_some_and(|p| {
                    p.starts_with(norm) && p.as_bytes().get(norm.len()) == Some(&b'\\')
                })
            }
        };
        if matched {
            return Some(entry);
        }
    }
    None
}

fn query_process_image_and_time(pid: u32) -> (Option<PathBuf>, u64) {
    if pid <= 4 {
        return (None, 0);
    }

    // Строго PROCESS_QUERY_LIMITED_INFORMATION для совместимости с защищёнными процессами и античитами
    let Ok(handle) = (unsafe { OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, false, pid) }) else {
        return (None, 0);
    };
    let _guard = HandleGuard(handle);

    let mut buf = [0u16; 1024];
    let mut size = buf.len() as u32;
    let exe_path = unsafe {
        if QueryFullProcessImageNameW(
            handle,
            PROCESS_NAME_FORMAT(0),
            PWSTR(buf.as_mut_ptr()),
            &mut size,
        )
        .is_ok()
        {
            Some(PathBuf::from(String::from_utf16_lossy(
                &buf[..size as usize],
            )))
        } else {
            None
        }
    };

    let ctime = query_times_from_handle(handle).unwrap_or(0);
    (exe_path, ctime)
}

fn query_process_times(pid: u32) -> Option<u64> {
    let handle = unsafe { OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, false, pid) }.ok()?;
    let _guard = HandleGuard(handle);
    query_times_from_handle(handle)
}

fn query_times_from_handle(handle: HANDLE) -> Option<u64> {
    let mut creation = FILETIME::default();
    let mut exit = FILETIME::default();
    let mut kernel = FILETIME::default();
    let mut user = FILETIME::default();
    unsafe {
        GetProcessTimes(handle, &mut creation, &mut exit, &mut kernel, &mut user).ok()?;
    }
    Some(((creation.dwHighDateTime as u64) << 32) | (creation.dwLowDateTime as u64))
}

fn take_process_snapshot() -> HashMap<u32, (u32, String)> {
    let mut map = HashMap::with_capacity(256);
    let Ok(snap) = (unsafe { CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0) }) else {
        return map;
    };
    let _guard = HandleGuard(snap);

    let mut entry = PROCESSENTRY32W {
        dwSize: std::mem::size_of::<PROCESSENTRY32W>() as u32,
        ..Default::default()
    };

    unsafe {
        if Process32FirstW(snap, &mut entry).is_ok() {
            loop {
                let len = entry
                    .szExeFile
                    .iter()
                    .position(|&c| c == 0)
                    .unwrap_or(entry.szExeFile.len());
                let name = String::from_utf16_lossy(&entry.szExeFile[..len]);
                map.insert(entry.th32ProcessID, (entry.th32ParentProcessID, name));

                if Process32NextW(snap, &mut entry).is_err() {
                    break;
                }
            }
        }
    }
    map
}

fn read_tcp_ports_v4() -> Vec<(IpAddr, u16, u32)> {
    let mut size: u32 = 0;
    unsafe {
        let _ = GetExtendedTcpTable(
            None,
            &mut size,
            false,
            AF_INET.0 as u32,
            TCP_TABLE_OWNER_PID_ALL,
            0,
        );
    }
    if size == 0 {
        return Vec::new();
    }

    let mut buf = vec![0u32; (size as usize).div_ceil(4)];
    let ret = unsafe {
        GetExtendedTcpTable(
            Some(buf.as_mut_ptr() as *mut _),
            &mut size,
            false,
            AF_INET.0 as u32,
            TCP_TABLE_OWNER_PID_ALL,
            0,
        )
    };
    if ret != 0 {
        return Vec::new();
    }

    let table = unsafe { &*(buf.as_ptr() as *const MIB_TCPTABLE_OWNER_PID) };
    let count = table.dwNumEntries as usize;
    let rows = unsafe { std::slice::from_raw_parts(table.table.as_ptr(), count) };

    rows.iter()
        .map(|r: &MIB_TCPROW_OWNER_PID| {
            let port = u16::from_be(r.dwLocalPort as u16);
            (
                IpAddr::V4(Ipv4Addr::from(r.dwLocalAddr.to_ne_bytes())),
                port,
                r.dwOwningPid,
            )
        })
        .collect()
}

fn read_udp_ports_v4() -> Vec<(IpAddr, u16, u32)> {
    let mut size: u32 = 0;
    unsafe {
        let _ = GetExtendedUdpTable(
            None,
            &mut size,
            false,
            AF_INET.0 as u32,
            UDP_TABLE_OWNER_PID,
            0,
        );
    }
    if size == 0 {
        return Vec::new();
    }

    let mut buf = vec![0u32; (size as usize).div_ceil(4)];
    let ret = unsafe {
        GetExtendedUdpTable(
            Some(buf.as_mut_ptr() as *mut _),
            &mut size,
            false,
            AF_INET.0 as u32,
            UDP_TABLE_OWNER_PID,
            0,
        )
    };
    if ret != 0 {
        return Vec::new();
    }

    let table = unsafe { &*(buf.as_ptr() as *const MIB_UDPTABLE_OWNER_PID) };
    let count = table.dwNumEntries as usize;
    let rows = unsafe { std::slice::from_raw_parts(table.table.as_ptr(), count) };

    rows.iter()
        .map(|r: &MIB_UDPROW_OWNER_PID| {
            let port = u16::from_be(r.dwLocalPort as u16);
            (
                IpAddr::V4(Ipv4Addr::from(r.dwLocalAddr.to_ne_bytes())),
                port,
                r.dwOwningPid,
            )
        })
        .collect()
}

fn read_tcp_ports() -> Vec<(IpAddr, u16, u32)> {
    let mut rows = read_tcp_ports_v4();
    rows.extend(read_tcp_ports_v6());
    rows
}

fn read_udp_ports() -> Vec<(IpAddr, u16, u32)> {
    let mut rows = read_udp_ports_v4();
    rows.extend(read_udp_ports_v6());
    rows
}

fn read_tcp_ports_v6() -> Vec<(IpAddr, u16, u32)> {
    let mut size = 0;
    unsafe {
        let _ = GetExtendedTcpTable(
            None,
            &mut size,
            false,
            AF_INET6.0 as u32,
            TCP_TABLE_OWNER_PID_ALL,
            0,
        );
    }
    if size == 0 {
        return Vec::new();
    }
    let mut buf = vec![0u32; (size as usize).div_ceil(4)];
    let ret = unsafe {
        GetExtendedTcpTable(
            Some(buf.as_mut_ptr().cast()),
            &mut size,
            false,
            AF_INET6.0 as u32,
            TCP_TABLE_OWNER_PID_ALL,
            0,
        )
    };
    if ret != 0 {
        return Vec::new();
    }
    let table = unsafe { &*(buf.as_ptr().cast::<MIB_TCP6TABLE_OWNER_PID>()) };
    let rows =
        unsafe { std::slice::from_raw_parts(table.table.as_ptr(), table.dwNumEntries as usize) };
    rows.iter()
        .map(|r: &MIB_TCP6ROW_OWNER_PID| {
            (
                IpAddr::V6(Ipv6Addr::from(r.ucLocalAddr)),
                u16::from_be(r.dwLocalPort as u16),
                r.dwOwningPid,
            )
        })
        .collect()
}

fn read_udp_ports_v6() -> Vec<(IpAddr, u16, u32)> {
    let mut size = 0;
    unsafe {
        let _ = GetExtendedUdpTable(
            None,
            &mut size,
            false,
            AF_INET6.0 as u32,
            UDP_TABLE_OWNER_PID,
            0,
        );
    }
    if size == 0 {
        return Vec::new();
    }
    let mut buf = vec![0u32; (size as usize).div_ceil(4)];
    let ret = unsafe {
        GetExtendedUdpTable(
            Some(buf.as_mut_ptr().cast()),
            &mut size,
            false,
            AF_INET6.0 as u32,
            UDP_TABLE_OWNER_PID,
            0,
        )
    };
    if ret != 0 {
        return Vec::new();
    }
    let table = unsafe { &*(buf.as_ptr().cast::<MIB_UDP6TABLE_OWNER_PID>()) };
    let rows =
        unsafe { std::slice::from_raw_parts(table.table.as_ptr(), table.dwNumEntries as usize) };
    rows.iter()
        .map(|r: &MIB_UDP6ROW_OWNER_PID| {
            (
                IpAddr::V6(Ipv6Addr::from(r.ucLocalAddr)),
                u16::from_be(r.dwLocalPort as u16),
                r.dwOwningPid,
            )
        })
        .collect()
}

pub fn is_bypass_ipv4(ip: Ipv4Addr) -> bool {
    ip.is_loopback()
        || ip.is_private()
        || ip.is_link_local()
        || ip.is_multicast()
        || ip.is_broadcast()
        || ip.is_unspecified()
}

#[cfg(test)]
mod tests {
    use super::*;
    use proxy_common::config::{RuleEntry, RuleKind};

    fn test_config() -> AppConfig {
        let mut cfg = AppConfig::default();
        cfg.rules.entries = vec![RuleEntry {
            kind: RuleKind::ExeName,
            pattern: "discord.exe".into(),
            action: RuleAction::Proxy,
            socks_port: None,
            domains: Vec::new(),
        }];
        cfg
    }

    fn owner(pid: u32) -> PortOwner {
        PortOwner {
            pid,
            exe_name: String::new(),
            action: RuleAction::Direct,
            socks_port: None,
            domains: Vec::new(),
            is_mihomo: false,
            last_seen: Instant::now(),
        }
    }

    #[test]
    fn process_list_filters_sorts_and_deduplicates() {
        use proxy_common::ipc::RunningProcess;
        let make = |sample_pid, name: &str, path: Option<&str>| RunningProcess { sample_pid, exe_name: name.into(), exe_path: path.map(str::to_owned), is_proxied: false };
        let mut proxy = make(9, "A.exe", Some("C:\\a.exe"));
        proxy.is_proxied = true;
        let mut list = vec![make(8, "z.exe", None), proxy, make(7, "a.exe", Some("c:\\A.exe")), make(4, "system", Some("C:\\system.exe")), make(10, "", None), make(11, "MiHoMo.ExE", Some("C:\\mihomo.exe")), make(12, "z.exe", Some("C:\\z.exe"))];
        normalize_process_list(&mut list);
        assert_eq!(list.len(), 2);
        assert_eq!(list[0].sample_pid, 7);
        assert!(list[0].is_proxied);
        assert_eq!(list[1].exe_name, "z.exe");
    }

    #[test]
    fn address_lookup_and_udp_fallback_priority() {
        let table = ProcessTable::new();
        let ip: IpAddr = "192.0.2.1".parse().unwrap();
        let other: IpAddr = "192.0.2.2".parse().unwrap();
        let v4_any = IpAddr::V4(Ipv4Addr::UNSPECIFIED);
        let v6_any = IpAddr::V6(Ipv6Addr::UNSPECIFIED);
        table.ports.insert((Proto::Udp, v6_any, 53), owner(1));
        assert_eq!(table.lookup_port(Proto::Udp, ip, 53).unwrap().pid, 1);
        table.ports.insert((Proto::Udp, v4_any, 53), owner(2));
        table.ports.insert((Proto::Udp, ip, 53), owner(3));
        assert_eq!(table.lookup_port(Proto::Udp, ip, 53).unwrap().pid, 3);
        assert_eq!(table.lookup_port(Proto::Udp, other, 53).unwrap().pid, 2);
        assert!(table.lookup_port(Proto::Tcp, ip, 53).is_none());
        table.ports.insert((Proto::Tcp, other, 53), owner(4));
        assert!(table.lookup_port(Proto::Tcp, ip, 53).is_none());
        table.invalidate_port(Proto::Udp, ip, 53);
        assert_eq!(table.lookup_port(Proto::Udp, ip, 53).unwrap().pid, 2);
        assert!(
            table
                .lookup_port(Proto::Udp, "2001:db8::1".parse().unwrap(), 53)
                .is_some()
        );
    }

    #[test]
    fn tcp_wildcard_lookup_and_invalidation() {
        let table = ProcessTable::new();
        let ip: IpAddr = "192.0.2.1".parse().unwrap();
        let v4_any = IpAddr::V4(Ipv4Addr::UNSPECIFIED);
        let v6: IpAddr = "2001:db8::1".parse().unwrap();
        let v6_any = IpAddr::V6(Ipv6Addr::UNSPECIFIED);
        table.ports.insert((Proto::Tcp, v4_any, 80), owner(1));
        table.ports.insert((Proto::Tcp, v6_any, 80), owner(2));
        assert_eq!(table.lookup_port(Proto::Tcp, ip, 80).unwrap().pid, 1);
        assert_eq!(table.lookup_port(Proto::Tcp, v6, 80).unwrap().pid, 2);
        table.ports.insert((Proto::Tcp, ip, 80), owner(3));
        table.invalidate_port(Proto::Tcp, ip, 80);
        assert_eq!(table.lookup_port(Proto::Tcp, ip, 80).unwrap().pid, 1);
        table.invalidate_port(Proto::Tcp, ip, 80);
        assert!(table.lookup_port(Proto::Tcp, ip, 80).is_none());
        table.invalidate_port(Proto::Tcp, v6, 80);
        assert!(table.lookup_port(Proto::Tcp, v6, 80).is_none());
    }

    #[test]
    fn rule_matching_exe_name() {
        let cfg = test_config();
        let meta = ProcMeta {
            parent_pid: 1,
            creation_time: 100,
            exe_path: Some(PathBuf::from(r"C:\Games\Discord\discord.exe")),
            exe_name: "discord.exe".into(),
        };
        assert_eq!(match_rules(&meta, &cfg).map(|rule| rule.action), Some(RuleAction::Proxy));
    }

    #[test]
    fn bypass_lan_and_public() {
        assert!(is_bypass_ipv4(Ipv4Addr::new(127, 0, 0, 1)));
        assert!(is_bypass_ipv4(Ipv4Addr::new(192, 168, 1, 10)));
        assert!(is_bypass_ipv4(Ipv4Addr::new(10, 0, 0, 5)));
        assert!(is_bypass_ipv4(Ipv4Addr::new(224, 0, 0, 1)));
        assert!(!is_bypass_ipv4(Ipv4Addr::new(8, 8, 8, 8)));
        assert!(!is_bypass_ipv4(Ipv4Addr::new(1, 1, 1, 1)));
    }

    #[test]
    fn loop_prevention_mihomo_descendant() {
        let mut snap = HashMap::new();
        snap.insert(100, (50, "mihomo.exe".into()));
        snap.insert(101, (100, "helper.exe".into()));
        snap.insert(200, (10, "game.exe".into()));

        // target=100, pid=101 (child of mihomo) -> true
        assert!(is_descendant_of(101, Some(100), &snap, &|p| if p == 100 {
            50
        } else {
            60
        }));
        // pid=200 не потомок -> false
        assert!(!is_descendant_of(200, Some(100), &snap, &|_| 50));
    }
}

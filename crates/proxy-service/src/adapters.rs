use anyhow::{Context, Result};
use ndisapi::Ndisapi;
use proxy_common::ipc::AdapterInfo;
use std::collections::HashMap;
use windows::Win32::Foundation::ERROR_BUFFER_OVERFLOW;
use windows::Win32::NetworkManagement::IpHelper::{GetAdaptersAddresses, IP_ADAPTER_ADDRESSES_LH, GAA_FLAG_SKIP_ANYCAST, GAA_FLAG_SKIP_MULTICAST, GAA_FLAG_SKIP_DNS_SERVER};
use windows::Win32::NetworkManagement::Ndis::IfOperStatusUp;
use windows::Win32::Networking::WinSock::AF_UNSPEC;

pub fn list_adapters(selected: &[String]) -> Result<Vec<AdapterInfo>> {
    let ndis = Ndisapi::new("NDISRD").context("open NDISRD")?;
    let devices = ndis.get_tcpip_bound_adapters_info().context("enumerate NDISAPI adapters")?;
    let mut size = 16 * 1024u32;
    let flags = GAA_FLAG_SKIP_ANYCAST | GAA_FLAG_SKIP_MULTICAST | GAA_FLAG_SKIP_DNS_SERVER;
    let mut attempts = 0;
    let buffer = loop {
        let mut buffer = vec![0usize; (size as usize).div_ceil(std::mem::size_of::<usize>())];
        let status = unsafe { GetAdaptersAddresses(AF_UNSPEC.0 as u32, flags, None, Some(buffer.as_mut_ptr().cast()), &mut size) };
        if status == 0 { break buffer; }
        attempts += 1;
        if status != ERROR_BUFFER_OVERFLOW.0 || attempts >= 3 || size > 16 * 1024 * 1024 {
            anyhow::bail!("GetAdaptersAddresses failed: {status}");
        }
    };
    let mut details = HashMap::new();
    let mut current = buffer.as_ptr().cast::<IP_ADAPTER_ADDRESSES_LH>();
    while !current.is_null() {
        let adapter = unsafe { &*current };
        let guid = unsafe { adapter.AdapterName.to_string() }.unwrap_or_default().to_ascii_lowercase();
        let friendly = if adapter.FriendlyName.is_null() { String::new() } else { unsafe { adapter.FriendlyName.to_string() }.unwrap_or_default() };
        let description = if adapter.Description.is_null() { String::new() } else { unsafe { adapter.Description.to_string() }.unwrap_or_default() };
        details.insert(guid, (friendly, description, adapter.OperStatus == IfOperStatusUp));
        current = adapter.Next;
    }
    Ok(devices.into_iter().map(|device| {
        let name = device.get_name().to_string();
        let guid = name.find('{').and_then(|start| name[start..].find('}').map(|end| name[start..=start + end].to_ascii_lowercase()));
        let (friendly_name, description, is_up) = guid.as_ref().and_then(|key| details.get(key)).cloned().unwrap_or_default();
        let is_selected = selected.is_empty() || selected.iter().any(|s| s.eq_ignore_ascii_case(&name) || guid.as_ref().is_some_and(|g| g.eq_ignore_ascii_case(s)));
        AdapterInfo { device_name: name, friendly_name, description, is_up, is_selected }
    }).collect())
}

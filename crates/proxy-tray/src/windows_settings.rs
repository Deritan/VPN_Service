use std::ffi::{OsStr, OsString, c_void};
use std::io;
use std::os::windows::ffi::{OsStrExt, OsStringExt};
use std::path::{Path, PathBuf};
use std::ptr;

const SERVICE_NAME: &str = "VpnProxyRouter";
const RUN_KEY: &str = "Software\\Microsoft\\Windows\\CurrentVersion\\Run";
const RUN_VALUE: &str = "VpnProxyTray";
const SERVICE_QUERY_STATUS: u32 = 0x0004;
const SC_MANAGER_CONNECT: u32 = 0x0001;
const KEY_QUERY_VALUE: u32 = 0x0001;
const KEY_SET_VALUE: u32 = 0x0002;
const REG_SZ: u32 = 1;
const REG_DWORD: u32 = 4;
const ERROR_FILE_NOT_FOUND: i32 = 2;
const ERROR_MORE_DATA: i32 = 234;
const HKEY_CURRENT_USER: isize = 0x80000001u32 as i32 as isize;
const PERSONALIZE_KEY: &str = r"Software\Microsoft\Windows\CurrentVersion\Themes\Personalize";
const SYSTEM_USES_LIGHT_THEME: &str = "SystemUsesLightTheme";

type Handle = *mut c_void;

#[repr(C)]
#[derive(Default)]
struct RawServiceStatus {
    service_type: u32,
    current_state: u32,
    controls_accepted: u32,
    win32_exit_code: u32,
    service_specific_exit_code: u32,
    checkpoint: u32,
    wait_hint: u32,
}

#[link(name = "advapi32")]
unsafe extern "system" {
    fn OpenSCManagerW(machine: *const u16, database: *const u16, access: u32) -> Handle;
    fn OpenServiceW(manager: Handle, name: *const u16, access: u32) -> Handle;
    fn QueryServiceStatus(service: Handle, status: *mut RawServiceStatus) -> i32;
    fn CloseServiceHandle(handle: Handle) -> i32;
    fn RegOpenKeyExW(key: Handle, subkey: *const u16, options: u32, access: u32, result: *mut Handle) -> i32;
    fn RegCreateKeyExW(key: Handle, subkey: *const u16, reserved: u32, class: *const u16, options: u32, access: u32, security: *const c_void, result: *mut Handle, disposition: *mut u32) -> i32;
    fn RegQueryValueExW(key: Handle, name: *const u16, reserved: *mut u32, kind: *mut u32, data: *mut u8, size: *mut u32) -> i32;
    fn RegSetValueExW(key: Handle, name: *const u16, reserved: u32, kind: u32, data: *const u8, size: u32) -> i32;
    fn RegDeleteValueW(key: Handle, name: *const u16) -> i32;
    fn RegCloseKey(key: Handle) -> i32;
}

#[link(name = "shell32")]
unsafe extern "system" {
    fn ShellExecuteW(hwnd: Handle, operation: *const u16, file: *const u16, parameters: *const u16, directory: *const u16, show: i32) -> Handle;
}

struct ScHandle(Handle);
impl Drop for ScHandle {
    fn drop(&mut self) { unsafe { CloseServiceHandle(self.0); } }
}
struct RegHandle(Handle);
impl Drop for RegHandle {
    fn drop(&mut self) { unsafe { RegCloseKey(self.0); } }
}

fn wide(value: &OsStr) -> io::Result<Vec<u16>> {
    let mut result: Vec<u16> = value.encode_wide().collect();
    if result.contains(&0) {
        return Err(io::Error::new(io::ErrorKind::InvalidInput, "embedded NUL"));
    }
    result.push(0);
    Ok(result)
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ServiceStatus {
    NotInstalled,
    Stopped,
    Running,
}

/// Transitional or paused service states are reported as errors.
pub fn service_status() -> io::Result<ServiceStatus> {
    service_status_inner().map_err(|e| io::Error::new(e.kind(), format!("query VpnProxyRouter service: {e}")))
}

fn service_status_inner() -> io::Result<ServiceStatus> {
    unsafe {
        let manager = OpenSCManagerW(ptr::null(), ptr::null(), SC_MANAGER_CONNECT);
        if manager.is_null() { return Err(io::Error::last_os_error()); }
        let manager = ScHandle(manager);
        let name = wide(OsStr::new(SERVICE_NAME))?;
        let service = OpenServiceW(manager.0, name.as_ptr(), SERVICE_QUERY_STATUS);
        if service.is_null() {
            let error = io::Error::last_os_error();
            return if error.raw_os_error() == Some(1060) { Ok(ServiceStatus::NotInstalled) } else { Err(error) };
        }
        let service = ScHandle(service);
        let mut status = RawServiceStatus::default();
        if QueryServiceStatus(service.0, &mut status) == 0 { return Err(io::Error::last_os_error()); }
        match status.current_state {
            1 => Ok(ServiceStatus::Stopped),
            4 => Ok(ServiceStatus::Running),
            state => Err(io::Error::other(format!("service is in state {state}"))),
        }
    }
}

/// Resolves an executable next to the tray executable without searching PATH.
pub fn sibling_path(current_exe: &Path, name: &str) -> io::Result<PathBuf> {
    let name_path = Path::new(name);
    if name_path.components().count() != 1 || !matches!(name_path.components().next(), Some(std::path::Component::Normal(_))) {
        return Err(io::Error::new(io::ErrorKind::InvalidInput, "expected a sibling filename"));
    }
    let parent = current_exe.parent().filter(|p| !p.as_os_str().is_empty())
        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, "executable has no parent directory"))?;
    Ok(parent.join(name))
}

/// Quotes one argument according to Windows command-line parsing rules.
pub fn quote_argument(arg: &OsStr) -> OsString {
    let mut out = vec![b'"' as u16];
    let mut slashes = 0;
    for c in arg.encode_wide() {
        if c == b'\\' as u16 { slashes += 1; continue; }
        if c == b'"' as u16 {
            out.extend(std::iter::repeat_n(b'\\' as u16, slashes * 2 + 1));
        } else {
            out.extend(std::iter::repeat_n(b'\\' as u16, slashes));
        }
        slashes = 0;
        out.push(c);
    }
    out.extend(std::iter::repeat_n(b'\\' as u16, slashes * 2));
    out.push(b'"' as u16);
    OsString::from_wide(&out)
}

/// Launches proxy-service.exe from the tray directory with the UAC elevation verb.
/// Success means the shell accepted the launch, not that the process completed successfully.
pub fn launch_elevated(args: &str) -> io::Result<()> {
    launch_elevated_inner(args).map_err(|e| io::Error::new(e.kind(), format!("launch elevated proxy-service.exe: {e}")))
}

fn launch_elevated_inner(args: &str) -> io::Result<()> {
    let exe = sibling_path(&std::env::current_exe()?, "proxy-service.exe")?;
    let parameters = OsString::from(args);
    let operation = wide(OsStr::new("runas"))?;
    let exe = wide(exe.as_os_str())?;
    let parameters = wide(&parameters)?;
    let show = if args == "--console" { 0 } else { 1 }; // SW_HIDE / SW_SHOWNORMAL
    let result = unsafe { ShellExecuteW(ptr::null_mut(), operation.as_ptr(), exe.as_ptr(), parameters.as_ptr(), ptr::null(), show) } as isize;
    if result <= 32 {
        return Err(io::Error::other(format!("ShellExecuteW failed with code {result}")));
    }
    Ok(())
}

pub fn open_url(url: &str) -> io::Result<()> {
    let operation = wide(OsStr::new("open"))?;
    let url = wide(OsStr::new(url))?;
    let result = unsafe { ShellExecuteW(ptr::null_mut(), operation.as_ptr(), url.as_ptr(), ptr::null(), ptr::null(), 1) } as isize;
    if result <= 32 {
        return Err(io::Error::other(format!("ShellExecuteW failed with code {result}")));
    }
    Ok(())
}

fn open_run_key(access: u32, create: bool) -> io::Result<RegHandle> {
    let key = wide(OsStr::new(RUN_KEY))?;
    let mut result = ptr::null_mut();
    let code = unsafe {
        if create {
            RegCreateKeyExW(HKEY_CURRENT_USER as Handle, key.as_ptr(), 0, ptr::null(), 0, access, ptr::null(), &mut result, ptr::null_mut())
        } else {
            RegOpenKeyExW(HKEY_CURRENT_USER as Handle, key.as_ptr(), 0, access, &mut result)
        }
    };
    if code != 0 { return Err(io::Error::from_raw_os_error(code)); }
    Ok(RegHandle(result))
}

/// Reads the configured Run command, or None when the value does not exist.
pub fn autostart_command() -> io::Result<Option<OsString>> {
    let key = match open_run_key(KEY_QUERY_VALUE, false) {
        Err(e) if e.raw_os_error() == Some(ERROR_FILE_NOT_FOUND) => return Ok(None),
        result => result?,
    };
    let name = wide(OsStr::new(RUN_VALUE))?;
    loop {
        let mut kind = 0;
        let mut size = 0;
        let code = unsafe { RegQueryValueExW(key.0, name.as_ptr(), ptr::null_mut(), &mut kind, ptr::null_mut(), &mut size) };
        if code == ERROR_FILE_NOT_FOUND { return Ok(None); }
        if code != 0 { return Err(io::Error::from_raw_os_error(code)); }
        if kind != REG_SZ || size % 2 != 0 { return Err(io::Error::new(io::ErrorKind::InvalidData, "invalid autostart registry value")); }
        let mut data = vec![0u16; (size as usize / 2).saturating_add(1)];
        let mut bytes = (data.len() * 2) as u32;
        let code = unsafe { RegQueryValueExW(key.0, name.as_ptr(), ptr::null_mut(), &mut kind, data.as_mut_ptr().cast(), &mut bytes) };
        if code == ERROR_MORE_DATA { continue; }
        if code == ERROR_FILE_NOT_FOUND { return Ok(None); }
        if code != 0 { return Err(io::Error::from_raw_os_error(code)); }
        if kind != REG_SZ || bytes % 2 != 0 { return Err(io::Error::new(io::ErrorKind::InvalidData, "invalid autostart registry value")); }
        data.truncate(bytes as usize / 2);
        if data.last() == Some(&0) { data.pop(); }
        if data.contains(&0) { return Err(io::Error::new(io::ErrorKind::InvalidData, "embedded NUL in autostart command")); }
        return Ok(Some(OsString::from_wide(&data)));
    }
}

/// Returns whether our Run value is present.
pub fn autostart_enabled() -> io::Result<bool> {
    autostart_command().map(|command| command.is_some()).map_err(|e| io::Error::new(e.kind(), format!("read VpnProxyTray autostart: {e}")))
}

/// Enables autostart for the current tray executable or removes its Run value.
pub fn set_autostart(enabled: bool) -> io::Result<()> {
    set_autostart_inner(enabled).map_err(|e| io::Error::new(e.kind(), format!("set VpnProxyTray autostart to {enabled}: {e}")))
}

fn set_autostart_inner(enabled: bool) -> io::Result<()> {
    let key = match open_run_key(KEY_SET_VALUE, enabled) {
        Err(e) if !enabled && e.raw_os_error() == Some(ERROR_FILE_NOT_FOUND) => return Ok(()),
        result => result?,
    };
    let name = wide(OsStr::new(RUN_VALUE))?;
    let code = if enabled {
        let command = quote_argument(std::env::current_exe()?.as_os_str());
        let data = wide(&command)?;
        let size = u32::try_from(data.len() * 2).map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "autostart command too long"))?;
        unsafe { RegSetValueExW(key.0, name.as_ptr(), 0, REG_SZ, data.as_ptr().cast(), size) }
    } else {
        unsafe { RegDeleteValueW(key.0, name.as_ptr()) }
    };
    if code != 0 && !(code == ERROR_FILE_NOT_FOUND && !enabled) { return Err(io::Error::from_raw_os_error(code)); }
    Ok(())
}

/// Reads `HKCU\Software\Microsoft\Windows\CurrentVersion\Themes\Personalize\SystemUsesLightTheme`.
/// Returns `true` when the taskbar uses a light theme (`1`), `false` for dark (`0`) or on error.
pub fn system_uses_light_theme() -> bool {
    let Ok(key_path) = wide(OsStr::new(PERSONALIZE_KEY)) else {
        return false;
    };
    let Ok(value_name) = wide(OsStr::new(SYSTEM_USES_LIGHT_THEME)) else {
        return false;
    };
    let mut handle = ptr::null_mut();
    let code = unsafe {
        RegOpenKeyExW(
            HKEY_CURRENT_USER as Handle,
            key_path.as_ptr(),
            0,
            KEY_QUERY_VALUE,
            &mut handle,
        )
    };
    if code != 0 {
        return false;
    }
    let key = RegHandle(handle);
    let mut kind = 0u32;
    let mut data = 0u32;
    let mut size = std::mem::size_of::<u32>() as u32;
    let code = unsafe {
        RegQueryValueExW(
            key.0,
            value_name.as_ptr(),
            ptr::null_mut(),
            &mut kind,
            (&mut data as *mut u32).cast(),
            &mut size,
        )
    };
    code == 0 && kind == REG_DWORD && size == 4 && data != 0
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn quotes_windows_arguments() {
        assert_eq!(quote_argument(OsStr::new(r"C:\Program Files\app.exe")), OsString::from(r#""C:\Program Files\app.exe""#));
        assert_eq!(quote_argument(OsStr::new("")), OsString::from("\"\""));
        assert_eq!(quote_argument(OsStr::new("a\\\"b\\")), OsString::from("\"a\\\\\\\"b\\\\\""));
    }

    #[test]
    fn resolves_only_sibling_filenames() {
        assert_eq!(sibling_path(Path::new(r"C:\Program Files\VPN\proxy-tray.exe"), "proxy-service.exe").unwrap(), PathBuf::from(r"C:\Program Files\VPN\proxy-service.exe"));
        assert!(sibling_path(Path::new(r"C:\VPN\proxy-tray.exe"), r"..\other.exe").is_err());
        assert!(sibling_path(Path::new(r"C:\VPN\proxy-tray.exe"), r"C:\other.exe").is_err());
    }
}

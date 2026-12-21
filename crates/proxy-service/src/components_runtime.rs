use std::ffi::c_void;
use std::io;
use std::os::windows::io::AsRawHandle;
use std::thread;
use std::time::{Duration, Instant};

use anyhow::{Context, Result, bail, ensure};
use proxy_common::ipc::{IpcRequest, IpcResponse};
use crate::service::SERVICE_NAME;
use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
use tokio::net::windows::named_pipe::{ClientOptions, NamedPipeClient};
use windows_service::service::{Service, ServiceAccess, ServiceState};
use windows_service::service_manager::{ServiceManager, ServiceManagerAccess};

const TIMEOUT: Duration = Duration::from_secs(30);
const POLL_INTERVAL: Duration = Duration::from_millis(100);
const ERROR_SERVICE_DOES_NOT_EXIST: i32 = 1060;
const ERROR_FILE_NOT_FOUND: i32 = 2;
const PROCESS_SYNCHRONIZE: u32 = 0x0010_0000;
const TOKEN_QUERY: u32 = 0x0008;
const TOKEN_ELEVATION: u32 = 20;
const WAIT_OBJECT_0: u32 = 0;
const WAIT_TIMEOUT: u32 = 258;

type Handle = *mut c_void;

#[link(name = "kernel32")]
unsafe extern "system" {
    fn GetCurrentProcess() -> Handle;
    fn OpenProcess(access: u32, inherit: i32, pid: u32) -> Handle;
    fn CloseHandle(handle: Handle) -> i32;
    fn GetNamedPipeServerProcessId(pipe: Handle, pid: *mut u32) -> i32;
    fn WaitForSingleObject(handle: Handle, milliseconds: u32) -> u32;
}

#[link(name = "advapi32")]
unsafe extern "system" {
    fn OpenProcessToken(process: Handle, access: u32, token: *mut Handle) -> i32;
    fn GetTokenInformation(token: Handle, class: u32, information: *mut c_void, length: u32, returned: *mut u32) -> i32;
}

struct OwnedHandle(Handle);
impl Drop for OwnedHandle {
    fn drop(&mut self) { unsafe { CloseHandle(self.0); } }
}

/// Checks whether the current process has an elevated token.
pub fn is_admin() -> Result<bool> {
    let mut token = std::ptr::null_mut();
    if unsafe { OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &mut token) } == 0 {
        return Err(io::Error::last_os_error()).context("OpenProcessToken failed");
    }
    let token = OwnedHandle(token);
    let mut elevated: u32 = 0;
    let mut returned = 0;
    if unsafe { GetTokenInformation(token.0, TOKEN_ELEVATION, (&mut elevated as *mut u32).cast(), 4, &mut returned) } == 0 {
        return Err(io::Error::last_os_error()).context("GetTokenInformation(TokenElevation) failed");
    }
    ensure!(returned == 4 && elevated <= 1, "Invalid token elevation information");
    Ok(elevated != 0)
}

/// The caller must retain this value and explicitly restart after its operation,
/// including on errors. A service that was absent or stopped is never started.
#[must_use]
pub struct ServiceRestart { service: Option<Service> }

/// Stops a running service and records whether it needs to be restarted.
/// Transitional and paused states are rejected as ambiguous.
pub fn stop_service() -> Result<ServiceRestart> {
    let manager = ServiceManager::local_computer(None::<&str>, ServiceManagerAccess::CONNECT)
        .context("Failed to connect to Service Control Manager")?;
    let service = match manager.open_service(SERVICE_NAME, ServiceAccess::QUERY_STATUS | ServiceAccess::STOP | ServiceAccess::START) {
        Ok(service) => service,
        Err(windows_service::Error::Winapi(e)) if e.raw_os_error() == Some(ERROR_SERVICE_DOES_NOT_EXIST) => return Ok(ServiceRestart { service: None }),
        Err(e) => return Err(e).context("Failed to open service"),
    };
    match service.query_status().context("Failed to query service")?.current_state {
        ServiceState::Stopped => Ok(ServiceRestart { service: None }),
        ServiceState::Running => {
            service.stop().context("Failed to stop service")?;
            // Return the restart token even if waiting fails: the stop was already requested.
            Ok(ServiceRestart { service: Some(service) })
        }
        state => bail!("Ambiguous service state: {state:?}"),
    }
}

impl ServiceRestart {
    /// Waits until a requested stop has completed. Keep the token on failure.
    pub fn wait_stopped(&self) -> Result<()> {
        if let Some(service) = &self.service { wait_service(service, ServiceState::Stopped)?; }
        Ok(())
    }

    /// Restarts only a service stopped by this operation. The token remains
    /// usable after failure, allowing the caller to report or retry recovery.
    pub fn restart(&mut self) -> Result<()> {
        let Some(service) = &self.service else { return Ok(()); };
        wait_service(service, ServiceState::Stopped)?;
        service.start::<&str>(&[]).context("Failed to start service")?;
        wait_service(service, ServiceState::Running)?;
        self.service = None;
        Ok(())
    }
}

fn wait_service(service: &Service, target: ServiceState) -> Result<()> {
    let deadline = Instant::now() + TIMEOUT;
    loop {
        let status = service.query_status().context("Failed to query service")?;
        if status.current_state == target { return Ok(()); }
        let expected = if target == ServiceState::Stopped { ServiceState::StopPending } else { ServiceState::StartPending };
        ensure!(status.current_state == expected, "Unexpected service state {:?} while waiting for {target:?}", status.current_state);
        let remaining = deadline.saturating_duration_since(Instant::now());
        ensure!(!remaining.is_zero(), "Timed out waiting for service state {target:?}");
        thread::sleep(remaining.min(POLL_INTERVAL));
    }
}

async fn request(pipe: &mut NamedPipeClient, request: &IpcRequest) -> Result<IpcResponse> {
    let mut payload = serde_json::to_vec(request)?;
    payload.push(b'\n');
    pipe.write_all(&payload).await.context("Failed to write pipe request")?;
    let mut line = String::new();
    let mut reader = BufReader::new(pipe);
    let count = reader.read_line(&mut line).await.context("Failed to read pipe response")?;
    ensure!(count > 0 && line.ends_with('\n'), "Incomplete pipe response");
    serde_json::from_str(&line).context("Invalid pipe response")
}

const SHUTDOWN_GRACE: Duration = Duration::from_millis(100);

/// Stops a portable instance when its pipe exists and waits for the owning
/// process to exit. Returns `Ok(false)` only when opening the pipe reports
/// Win32 `ERROR_FILE_NOT_FOUND` (2). Every other open, protocol, identity,
/// shutdown, or wait failure is returned as an error.
///
/// The short grace period begins after the `StopPortable` response, allowing
/// the server's shutdown notification to start before the process wait.
/// Call from synchronous code outside a Tokio runtime.
pub fn stop_portable_if_present(pipe_name: &str) -> Result<bool> {
    let runtime = tokio::runtime::Builder::new_current_thread().enable_all().build()?;
    let process = runtime.block_on(async {
        tokio::time::timeout(TIMEOUT, async {
            let mut pipe = match ClientOptions::new().open(pipe_name) {
                Ok(pipe) => pipe,
                Err(error) if error.raw_os_error() == Some(ERROR_FILE_NOT_FOUND) => return Ok(None),
                Err(error) => return Err(error).context("Failed to open portable pipe"),
            };
            let mut pid = 0;
            if unsafe { GetNamedPipeServerProcessId(pipe.as_raw_handle().cast(), &mut pid) } == 0 {
                return Err(io::Error::last_os_error()).context("Failed to identify pipe server");
            }
            ensure!(pid != 0 && pid != std::process::id(), "Invalid portable server process ID");
            let handle = unsafe { OpenProcess(PROCESS_SYNCHRONIZE, 0, pid) };
            if handle.is_null() { return Err(io::Error::last_os_error()).context("Failed to open portable process"); }
            let process = OwnedHandle(handle);
            match request(&mut pipe, &IpcRequest::GetStatus).await? {
                IpcResponse::Status(status) if status.portable => (),
                IpcResponse::Error(e) => bail!("Portable status failed: {e}"),
                _ => bail!("Pipe does not identify a portable instance"),
            }
            match request(&mut pipe, &IpcRequest::StopPortable).await? {
                IpcResponse::Ok => {
                    tokio::time::sleep(SHUTDOWN_GRACE).await;
                    Ok(Some(process))
                }
                IpcResponse::Error(e) => bail!("Portable stop failed: {e}"),
                _ => bail!("Unexpected portable stop response"),
            }
        }).await.context("Timed out communicating with portable instance")?
    })?;
    let Some(process) = process else { return Ok(false); };
    match unsafe { WaitForSingleObject(process.0, TIMEOUT.as_millis() as u32) } {
        WAIT_OBJECT_0 => Ok(true),
        WAIT_TIMEOUT => bail!("Timed out waiting for portable process to exit"),
        _ => Err(io::Error::last_os_error()).context("Failed to wait for portable process"),
    }
}

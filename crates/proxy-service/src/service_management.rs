use std::ffi::OsString;
use std::path::{Path, PathBuf};
use std::thread;
use std::time::{Duration, Instant};

use anyhow::{Context, Result, bail};
use windows_service::service::{
    Service, ServiceAccess, ServiceErrorControl, ServiceInfo, ServiceStartType, ServiceState,
    ServiceType,
};
use windows_service::service_manager::{ServiceManager, ServiceManagerAccess};

use proxy_service::service::SERVICE_NAME;

const DISPLAY_NAME: &str = "VPN Proxy Router";
const WAIT_TIMEOUT: Duration = Duration::from_secs(10);
const POLL_INTERVAL: Duration = Duration::from_millis(100);
const ERROR_SERVICE_DOES_NOT_EXIST: i32 = 1060;
const ERROR_SERVICE_ALREADY_RUNNING: i32 = 1056;
const ERROR_SERVICE_NOT_ACTIVE: i32 = 1062;
const ERROR_SERVICE_EXISTS: i32 = 1073;
const ERROR_SERVICE_MARKED_FOR_DELETE: i32 = 1072;

/// Execute a CLI management command and return without starting the service dispatcher.
pub fn manage(command: &str, config_path: &Path) -> Result<()> {
    if !matches!(command, "install" | "uninstall" | "start" | "stop") {
        bail!("Unknown service management command: {command}");
    }
    let access = if command == "install" {
        ServiceManagerAccess::CONNECT | ServiceManagerAccess::CREATE_SERVICE
    } else {
        ServiceManagerAccess::CONNECT
    };
    let manager = ServiceManager::local_computer(None::<&str>, access)
        .context("Failed to connect to the Service Control Manager")?;
    match command {
        "install" => install(&manager, config_path),
        "uninstall" => uninstall(&manager),
        "start" => {
            let service = open(&manager, ServiceAccess::START | ServiceAccess::QUERY_STATUS)?;
            start(&service)
        }
        "stop" => {
            let service = open(&manager, ServiceAccess::STOP | ServiceAccess::QUERY_STATUS)?;
            stop(&service)
        }
        _ => unreachable!(),
    }
}

fn service_info(executable: PathBuf, config: PathBuf) -> ServiceInfo {
    ServiceInfo {
        name: SERVICE_NAME.into(),
        display_name: DISPLAY_NAME.into(),
        service_type: ServiceType::OWN_PROCESS,
        start_type: ServiceStartType::AutoStart,
        error_control: ServiceErrorControl::Normal,
        executable_path: executable,
        launch_arguments: vec![OsString::from("--config"), config.into_os_string()],
        dependencies: vec![],
        account_name: Some(OsString::from("LocalSystem")),
        account_password: None,
    }
}

fn install(manager: &ServiceManager, config_path: &Path) -> Result<()> {
    let executable = std::env::current_exe().context("Cannot locate service executable")?;
    let config = absolute_path(config_path)?;
    let info = service_info(executable, config);
    let access = ServiceAccess::CHANGE_CONFIG | ServiceAccess::START | ServiceAccess::STOP | ServiceAccess::QUERY_STATUS;
    let service = match manager.create_service(&info, access) {
        Ok(service) => service,
        Err(err) if is_error(&err, ERROR_SERVICE_EXISTS) => {
            let service = open(manager, access)?;
            stop(&service).context("Failed to stop existing service before updating it")?;
            service.change_config(&info).context("Failed to update service configuration")?;
            service
        }
        Err(err) => return Err(err).context("Failed to create service"),
    };
    start(&service).context("Failed to start installed service")
}

fn uninstall(manager: &ServiceManager) -> Result<()> {
    let service = match manager.open_service(SERVICE_NAME, ServiceAccess::STOP | ServiceAccess::QUERY_STATUS | ServiceAccess::DELETE) {
        Ok(service) => service,
        Err(err) if is_error(&err, ERROR_SERVICE_DOES_NOT_EXIST) || is_error(&err, ERROR_SERVICE_MARKED_FOR_DELETE) => return Ok(()),
        Err(err) => return Err(err).context("Failed to open service for uninstall"),
    };
    stop(&service).context("Failed to stop service before uninstall")?;
    match service.delete() {
        Ok(()) => Ok(()),
        Err(err) if is_error(&err, ERROR_SERVICE_MARKED_FOR_DELETE) => Ok(()),
        Err(err) => Err(err).context("Failed to delete service"),
    }
}

fn open(manager: &ServiceManager, access: ServiceAccess) -> Result<Service> {
    manager.open_service(SERVICE_NAME, access).context("Failed to open service")
}

fn start(service: &Service) -> Result<()> {
    let deadline = Instant::now() + WAIT_TIMEOUT;
    loop {
        let status = service.query_status().context("Failed to query service status")?;
        match status.current_state {
            ServiceState::Running => return Ok(()),
            ServiceState::Stopped => match service.start::<&str>(&[]) {
                Ok(()) => return wait_for(service, ServiceState::Running, deadline),
                Err(err) if is_error(&err, ERROR_SERVICE_ALREADY_RUNNING) => return wait_for(service, ServiceState::Running, deadline),
                Err(err) => return Err(err).context("Failed to start service"),
            },
            ServiceState::StartPending | ServiceState::StopPending => pause(deadline, "start")?,
            state => bail!("Cannot start service in state {state:?}"),
        }
    }
}

fn stop(service: &Service) -> Result<()> {
    let deadline = Instant::now() + WAIT_TIMEOUT;
    loop {
        let status = service.query_status().context("Failed to query service status")?;
        match status.current_state {
            ServiceState::Stopped => return Ok(()),
            ServiceState::StopPending | ServiceState::StartPending => pause(deadline, "stop")?,
            _ => match service.stop() {
                Ok(_) => return wait_for(service, ServiceState::Stopped, deadline),
                Err(err) if is_error(&err, ERROR_SERVICE_NOT_ACTIVE) => return wait_for(service, ServiceState::Stopped, deadline),
                Err(err) => return Err(err).context("Failed to stop service"),
            },
        }
    }
}

fn wait_for(service: &Service, target: ServiceState, deadline: Instant) -> Result<()> {
    loop {
        let status = service.query_status().context("Failed to query service status")?;
        if status.current_state == target {
            return Ok(());
        }
        if target == ServiceState::Running && status.current_state == ServiceState::Stopped {
            bail!("Service stopped before reaching Running (exit code: {:?})", status.exit_code);
        }
        pause(deadline, if target == ServiceState::Running { "start" } else { "stop" })?;
    }
}

fn pause(deadline: Instant, operation: &str) -> Result<()> {
    let remaining = deadline.saturating_duration_since(Instant::now());
    if remaining.is_zero() {
        bail!("Timed out waiting for service to {operation}");
    }
    thread::sleep(remaining.min(POLL_INTERVAL));
    Ok(())
}

fn is_error(error: &windows_service::Error, code: i32) -> bool {
    matches!(error, windows_service::Error::Winapi(err) if err.raw_os_error() == Some(code))
}

fn absolute_path(path: &Path) -> Result<PathBuf> {
    if path.is_absolute() {
        Ok(path.to_owned())
    } else if path.has_root() || matches!(path.components().next(), Some(std::path::Component::Prefix(_))) {
        bail!("Configuration path must be fully qualified or relative: {}", path.display())
    } else {
        Ok(std::env::current_dir().context("Cannot resolve current directory")?.join(path))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn bin_path_uses_executable_and_config_as_separate_arguments() {
        let executable = PathBuf::from(r"C:\Program Files\VPN Service\proxy-service.exe");
        let config = PathBuf::from(r"C:\ProgramData\VPN Service\config.toml");
        let info = service_info(executable.clone(), config.clone());
        assert_eq!(info.executable_path, executable);
        assert_eq!(info.launch_arguments, vec![OsString::from("--config"), config.into_os_string()]);
        assert_eq!(info.service_type, ServiceType::OWN_PROCESS);
        assert_eq!(info.start_type, ServiceStartType::AutoStart);
    }
}

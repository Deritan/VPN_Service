use anyhow::{Context, Result};
use proxy_common::DEFAULT_PIPE_NAME;
use proxy_common::ipc::{ControllerInfo, IpcRequest, IpcResponse, ServiceStatus};
use proxy_common::logging::LogEntry;
use std::fs::OpenOptions;
use std::io::{BufRead, BufReader, Write};

pub struct PipeClient {
    pipe_name: String,
}

impl Default for PipeClient {
    fn default() -> Self {
        Self::new(DEFAULT_PIPE_NAME)
    }
}

impl PipeClient {
    pub fn new(pipe_name: impl Into<String>) -> Self {
        Self {
            pipe_name: pipe_name.into(),
        }
    }

    pub fn send(&self, req: &IpcRequest) -> Result<IpcResponse> {
        let mut file = OpenOptions::new()
            .read(true)
            .write(true)
            .open(&self.pipe_name)
            .with_context(|| format!("Не удалось подключиться к {}", self.pipe_name))?;

        let mut payload = serde_json::to_string(req)?;
        payload.push('\n');
        file.write_all(payload.as_bytes())?;
        file.flush()?;

        let mut reader = BufReader::new(file);
        let mut line = String::new();
        reader.read_line(&mut line)?;
        Ok(serde_json::from_str(line.trim())?)
    }

    pub fn get_controller_info(&self) -> Result<ControllerInfo> {
        match self.send(&IpcRequest::GetControllerInfo)? {
            IpcResponse::ControllerInfo(info) => Ok(info),
            IpcResponse::Error(error) => anyhow::bail!(error),
            _ => anyhow::bail!("Неожиданный ответ службы"),
        }
    }

    pub fn get_status(&self) -> Result<ServiceStatus> {
        match self.send(&IpcRequest::GetStatus)? {
            IpcResponse::Status(s) => Ok(s),
            IpcResponse::Error(e) => anyhow::bail!(e),
            _ => anyhow::bail!("Неожиданный ответ службы"),
        }
    }

    pub fn set_enabled(&self, enabled: bool) -> Result<()> {
        match self.send(&IpcRequest::SetEnabled { enabled })? {
            IpcResponse::Ok => Ok(()),
            IpcResponse::Error(e) => anyhow::bail!(e),
            _ => anyhow::bail!("Неожиданный ответ службы"),
        }
    }

    #[allow(dead_code)]
    pub fn reload_config(&self) -> Result<()> {
        match self.send(&IpcRequest::ReloadConfig)? {
            IpcResponse::Ok => Ok(()),
            IpcResponse::Error(e) => anyhow::bail!(e),
            _ => anyhow::bail!("Неожиданный ответ службы"),
        }
    }

    pub fn restart_mihomo(&self) -> Result<()> {
        match self.send(&IpcRequest::RestartMihomo)? {
            IpcResponse::Ok => Ok(()),
            IpcResponse::Error(e) => anyhow::bail!(e),
            _ => anyhow::bail!("Неожиданный ответ службы"),
        }
    }

    pub fn poll_logs(&self, since_seq: u64, limit: usize) -> Result<Vec<LogEntry>> {
        match self.send(&IpcRequest::PollLogs { since_seq, limit })? {
            IpcResponse::Logs(entries) => Ok(entries),
            IpcResponse::Error(e) => anyhow::bail!(e),
            _ => anyhow::bail!("Неожиданный ответ службы"),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn controller_wire_format() {
        assert_eq!(serde_json::to_string(&IpcRequest::GetControllerInfo).unwrap(), "\"GetControllerInfo\"");
        let response: IpcResponse = serde_json::from_str(r#"{"ControllerInfo":{"controller_url":"http://127.0.0.1:9090","ui_url":"http://127.0.0.1:9090/ui/","secret":"secret","ui_installed":true,"ui_dir":"ui"}}"#).unwrap();
        match response {
            IpcResponse::ControllerInfo(info) => {
                assert_eq!(info.secret, "secret");
                assert!(info.ui_installed);
            }
            _ => panic!("unexpected response"),
        }
    }
}

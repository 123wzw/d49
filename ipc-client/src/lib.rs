use serde::{Deserialize, Serialize};
use std::error::Error;
use std::path::Path;
use std::process::Stdio;
use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
use tokio::net::UnixStream;
use tokio::process::Command;
use tokio::sync::mpsc;
use thiserror::Error;

#[derive(Debug, Error)]
pub enum IpcError {
    #[error("IO error: {0}")]
    Io(#[from] std::io::Error),
    #[error("JSON error: {0}")]
    Json(#[from] serde_json::Error),
    #[error("Helper process error: {0}")]
    HelperProcess(String),
    #[error("Connection failed")]
    ConnectionFailed,
    #[error("Operation failed: {0}")]
    OperationFailed(String),
}

#[derive(Debug, Serialize, Deserialize, Clone)]
pub enum SyscallType {
    Openat,
    Write,
    Connect,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub enum EventType {
    Syscall = 0,
    Block = 1,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SyscallEvent {
    pub timestamp: u64,
    pub pid: u32,
    pub syscall_type: SyscallType,
    pub comm: String,
    pub filename: Option<String>,
    pub write_count: Option<u32>,
    pub ip: Option<String>,
    pub port: Option<u16>,
    pub event_type: EventType,
}

#[derive(Debug, Serialize, Deserialize, Clone)]
pub enum RuleType {
    File = 0,
    Ip = 1,
}

#[derive(Debug, Serialize, Deserialize, Clone)]
pub struct FileRule {
    pub id: u32,
    pub pattern: String,
    pub enabled: bool,
}

#[derive(Debug, Serialize, Deserialize, Clone)]
pub struct IpRule {
    pub id: u32,
    pub ip: String,
    pub netmask: u32,
    pub enabled: bool,
}

#[derive(Debug, Serialize, Deserialize)]
enum IpcMessage {
    // 监控控制
    StartMonitoring,
    StopMonitoring,
    // 规则管理
    AddFileRule { pattern: String },
    RemoveFileRule { id: u32 },
    AddIpRule { ip: String, netmask: u32 },
    RemoveIpRule { id: u32 },
    ListRules,
    EnableBlocking { enabled: bool },
    // 事件
    Event(SyscallEvent),
    // 响应
    Ack,
    RulesResponse {
        file_rules: Vec<FileRule>,
        ip_rules: Vec<IpRule>,
        blocking_enabled: bool,
    },
    Error(String),
}

pub struct EbpfClient {
    socket_path: String,
    helper_process: Option<tokio::process::Child>,
    stream: Option<UnixStream>,
    event_tx: Option<mpsc::Sender<SyscallEvent>>,
}

impl EbpfClient {
    pub fn new(socket_path: String) -> Self {
        EbpfClient {
            socket_path,
            helper_process: None,
            stream: None,
            event_tx: None,
        }
    }

    pub async fn start_helper(&mut self, helper_path: &str) -> Result<(), IpcError> {
        if !Path::new(helper_path).exists() {
            return Err(IpcError::HelperProcess(format!(
                "Helper binary not found: {}",
                helper_path
            )));
        }

        let child = Command::new(helper_path)
            .arg("--socket")
            .arg(&self.socket_path)
            .stdout(Stdio::inherit())
            .stderr(Stdio::inherit())
            .spawn()?;

        self.helper_process = Some(child);

        tokio::time::sleep(tokio::time::Duration::from_millis(500)).await;

        Ok(())
    }

    pub async fn connect(&mut self) -> Result<(), IpcError> {
        for _ in 0..5 {
            match UnixStream::connect(&self.socket_path).await {
                Ok(stream) => {
                    self.stream = Some(stream);
                    return Ok(());
                }
                Err(_) => {
                    tokio::time::sleep(tokio::time::Duration::from_millis(200)).await;
                }
            }
        }
        Err(IpcError::ConnectionFailed)
    }

    pub fn set_event_sender(&mut self, tx: mpsc::Sender<SyscallEvent>) {
        self.event_tx = Some(tx);
    }

    async fn send_message(&mut self, msg: IpcMessage) -> Result<IpcMessage, IpcError> {
        if let Some(stream) = &mut self.stream {
            let (reader, writer) = stream.split();
            let mut writer = writer;
            let mut reader = BufReader::new(reader);

            let json = serde_json::to_string(&msg)? + "\n";
            writer.write_all(json.as_bytes()).await?;

            let mut response = String::new();
            reader.read_line(&mut response).await?;

            let response_msg: IpcMessage = serde_json::from_str(&response)?;
            Ok(response_msg)
        } else {
            Err(IpcError::ConnectionFailed)
        }
    }

    pub async fn start_monitoring(&mut self) -> Result<(), IpcError> {
        let response = self.send_message(IpcMessage::StartMonitoring).await?;
        match response {
            IpcMessage::Ack => Ok(()),
            IpcMessage::Error(e) => Err(IpcError::OperationFailed(e)),
            _ => Err(IpcError::OperationFailed("Unexpected response".into())),
        }
    }

    pub async fn stop_monitoring(&mut self) -> Result<(), IpcError> {
        let response = self.send_message(IpcMessage::StopMonitoring).await?;
        match response {
            IpcMessage::Ack => Ok(()),
            IpcMessage::Error(e) => Err(IpcError::OperationFailed(e)),
            _ => Err(IpcError::OperationFailed("Unexpected response".into())),
        }
    }

    pub async fn add_file_rule(&mut self, pattern: String) -> Result<(), IpcError> {
        let response = self.send_message(IpcMessage::AddFileRule { pattern }).await?;
        match response {
            IpcMessage::Ack => Ok(()),
            IpcMessage::Error(e) => Err(IpcError::OperationFailed(e)),
            _ => Err(IpcError::OperationFailed("Unexpected response".into())),
        }
    }

    pub async fn remove_file_rule(&mut self, id: u32) -> Result<(), IpcError> {
        let response = self.send_message(IpcMessage::RemoveFileRule { id }).await?;
        match response {
            IpcMessage::Ack => Ok(()),
            IpcMessage::Error(e) => Err(IpcError::OperationFailed(e)),
            _ => Err(IpcError::OperationFailed("Unexpected response".into())),
        }
    }

    pub async fn add_ip_rule(&mut self, ip: String, netmask: u32) -> Result<(), IpcError> {
        let response = self.send_message(IpcMessage::AddIpRule { ip, netmask }).await?;
        match response {
            IpcMessage::Ack => Ok(()),
            IpcMessage::Error(e) => Err(IpcError::OperationFailed(e)),
            _ => Err(IpcError::OperationFailed("Unexpected response".into())),
        }
    }

    pub async fn remove_ip_rule(&mut self, id: u32) -> Result<(), IpcError> {
        let response = self.send_message(IpcMessage::RemoveIpRule { id }).await?;
        match response {
            IpcMessage::Ack => Ok(()),
            IpcMessage::Error(e) => Err(IpcError::OperationFailed(e)),
            _ => Err(IpcError::OperationFailed("Unexpected response".into())),
        }
    }

    pub async fn list_rules(&mut self) -> Result<(Vec<FileRule>, Vec<IpRule>, bool), IpcError> {
        let response = self.send_message(IpcMessage::ListRules).await?;
        match response {
            IpcMessage::RulesResponse { file_rules, ip_rules, blocking_enabled } => {
                Ok((file_rules, ip_rules, blocking_enabled))
            }
            IpcMessage::Error(e) => Err(IpcError::OperationFailed(e)),
            _ => Err(IpcError::OperationFailed("Unexpected response".into())),
        }
    }

    pub async fn enable_blocking(&mut self, enabled: bool) -> Result<(), IpcError> {
        let response = self.send_message(IpcMessage::EnableBlocking { enabled }).await?;
        match response {
            IpcMessage::Ack => Ok(()),
            IpcMessage::Error(e) => Err(IpcError::OperationFailed(e)),
            _ => Err(IpcError::OperationFailed("Unexpected response".into())),
        }
    }

    pub fn start_event_loop(&mut self) -> Result<(), IpcError> {
        if let Some(stream) = &mut self.stream {
            let (reader, _) = stream.split();
            let mut reader = BufReader::new(reader);
            let event_tx = self.event_tx.clone();

            tokio::spawn(async move {
                let mut line = String::new();
                loop {
                    match reader.read_line(&mut line).await {
                        Ok(0) => break,
                        Ok(_) => {
                            if let Ok(msg) = serde_json::from_str::<IpcMessage>(&line) {
                                if let IpcMessage::Event(event) = msg {
                                    if let Some(tx) = &event_tx {
                                        let _ = tx.send(event).await;
                                    }
                                }
                            }
                            line.clear();
                        }
                        Err(_) => break,
                    }
                }
            });
        }
        Ok(())
    }

    pub async fn shutdown(&mut self) -> Result<(), IpcError> {
        if let Some(mut child) = self.helper_process.take() {
            let _ = child.kill().await;
        }
        let _ = std::fs::remove_file(&self.socket_path);
        Ok(())
    }
}

impl Drop for EbpfClient {
    fn drop(&mut self) {
        let _ = std::fs::remove_file(&self.socket_path);
    }
}

use aya::{maps::ring_buf::RingBuf, programs::TracePoint, Bpf};
use clap::Parser;
use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use std::sync::{Arc, Mutex};
use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
use tokio::net::{UnixListener, UnixStream};
use tokio::sync::mpsc;
use tokio::time::{interval, Duration};

#[derive(Parser, Debug)]
#[command(author, version, about, long_about = None)]
struct Args {
    #[arg(short, long, default_value = "/tmp/ebpf-helper.sock")]
    socket: String,
}

#[derive(Debug, Serialize, Deserialize)]
enum IpcMessage {
    StartMonitoring,
    StopMonitoring,
    AddFileRule { pattern: String },
    RemoveFileRule { id: u32 },
    AddIpRule { ip: String, netmask: u32 },
    RemoveIpRule { id: u32 },
    ListRules,
    EnableBlocking { enabled: bool },
    Event(SyscallEvent),
    Ack,
    RulesResponse {
        file_rules: Vec<FileRule>,
        ip_rules: Vec<IpRule>,
        blocking_enabled: bool,
    },
    Error(String),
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

struct MonitorState {
    is_running: bool,
    blocking_enabled: bool,
    file_rules: HashMap<u32, FileRule>,
    ip_rules: HashMap<u32, IpRule>,
    next_file_id: u32,
    next_ip_id: u32,
    _bpf: Option<Bpf>,
}

impl Default for MonitorState {
    fn default() -> Self {
        let mut file_rules = HashMap::new();
        file_rules.insert(0, FileRule {
            id: 0,
            pattern: "/etc/shadow".to_string(),
            enabled: true,
        });
        
        Self {
            is_running: false,
            blocking_enabled: true,
            file_rules,
            ip_rules: HashMap::new(),
            next_file_id: 1,
            next_ip_id: 0,
            _bpf: None,
        }
    }
}

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    let args = Args::parse();
    
    let socket_path = args.socket;
    
    if std::path::Path::new(&socket_path).exists() {
        std::fs::remove_file(&socket_path)?;
    }
    
    let listener = UnixListener::bind(&socket_path)?;
    println!("eBPF Helper listening on: {}", socket_path);
    
    let state = Arc::new(Mutex::new(MonitorState::default()));
    
    loop {
        match listener.accept().await {
            Ok((stream, _addr)) => {
                let state_clone = state.clone();
                tokio::spawn(async move {
                    if let Err(e) = handle_client(stream, state_clone).await {
                        eprintln!("Client error: {}", e);
                    }
                });
            }
            Err(e) => {
                eprintln!("Accept error: {}", e);
            }
        }
    }
}

async fn handle_client(
    stream: UnixStream,
    state: Arc<Mutex<MonitorState>>,
) -> Result<(), Box<dyn std::error::Error>> {
    let (reader, mut writer) = stream.split();
    let mut reader = BufReader::new(reader);
    let mut line = String::new();
    
    let (event_tx, mut event_rx) = mpsc::channel(1000);
    
    loop {
        tokio::select! {
            result = reader.read_line(&mut line) => {
                match result {
                    Ok(0) => break,
                    Ok(_) => {
                        let msg: IpcMessage = match serde_json::from_str(&line) {
                            Ok(msg) => msg,
                            Err(e) => {
                                let error_msg = IpcMessage::Error(format!("Invalid JSON: {}", e));
                                let response = serde_json::to_string(&error_msg)? + "\n";
                                writer.write_all(response.as_bytes()).await?;
                                line.clear();
                                continue;
                            }
                        };
                        line.clear();
                        
                        let response = handle_message(msg, state.clone(), event_tx.clone()).await?;
                        let response_json = serde_json::to_string(&response)? + "\n";
                        writer.write_all(response_json.as_bytes()).await?;
                    }
                    Err(e) => {
                        eprintln!("Read error: {}", e);
                        break;
                    }
                }
            }
            Some(event) = event_rx.recv() => {
                let msg = IpcMessage::Event(event);
                let response = serde_json::to_string(&msg)? + "\n";
                writer.write_all(response.as_bytes()).await?;
            }
        }
    }
    
    Ok(())
}

async fn handle_message(
    msg: IpcMessage,
    state: Arc<Mutex<MonitorState>>,
    event_tx: mpsc::Sender<SyscallEvent>,
) -> Result<IpcMessage, Box<dyn std::error::Error>> {
    match msg {
        IpcMessage::StartMonitoring => {
            let mut state_guard = state.lock().unwrap();
            if !state_guard.is_running {
                state_guard.is_running = true;
                let tx_clone = event_tx.clone();
                drop(state_guard);
                start_mock_monitoring(tx_clone, state.clone()).await;
            }
            Ok(IpcMessage::Ack)
        }
        IpcMessage::StopMonitoring => {
            let mut state_guard = state.lock().unwrap();
            state_guard.is_running = false;
            Ok(IpcMessage::Ack)
        }
        IpcMessage::AddFileRule { pattern } => {
            let mut state_guard = state.lock().unwrap();
            let id = state_guard.next_file_id;
            state_guard.file_rules.insert(id, FileRule {
                id,
                pattern,
                enabled: true,
            });
            state_guard.next_file_id += 1;
            Ok(IpcMessage::Ack)
        }
        IpcMessage::RemoveFileRule { id } => {
            let mut state_guard = state.lock().unwrap();
            state_guard.file_rules.remove(&id);
            Ok(IpcMessage::Ack)
        }
        IpcMessage::AddIpRule { ip, netmask } => {
            let mut state_guard = state.lock().unwrap();
            let id = state_guard.next_ip_id;
            state_guard.ip_rules.insert(id, IpRule {
                id,
                ip,
                netmask,
                enabled: true,
            });
            state_guard.next_ip_id += 1;
            Ok(IpcMessage::Ack)
        }
        IpcMessage::RemoveIpRule { id } => {
            let mut state_guard = state.lock().unwrap();
            state_guard.ip_rules.remove(&id);
            Ok(IpcMessage::Ack)
        }
        IpcMessage::ListRules => {
            let state_guard = state.lock().unwrap();
            let file_rules: Vec<FileRule> = state_guard.file_rules.values().cloned().collect();
            let ip_rules: Vec<IpRule> = state_guard.ip_rules.values().cloned().collect();
            Ok(IpcMessage::RulesResponse {
                file_rules,
                ip_rules,
                blocking_enabled: state_guard.blocking_enabled,
            })
        }
        IpcMessage::EnableBlocking { enabled } => {
            let mut state_guard = state.lock().unwrap();
            state_guard.blocking_enabled = enabled;
            Ok(IpcMessage::Ack)
        }
        _ => Ok(IpcMessage::Error("Unknown message".into())),
    }
}

async fn start_mock_monitoring(
    tx: mpsc::Sender<SyscallEvent>,
    state: Arc<Mutex<MonitorState>>,
) {
    tokio::spawn(async move {
        let mut counter = 0u64;
        let mut interval = interval(Duration::from_millis(100));
        
        loop {
            {
                let state_guard = state.lock().unwrap();
                if !state_guard.is_running {
                    break;
                }
            }
            
            interval.tick().await;
            counter += 1;
            
            let event = generate_mock_event(counter, &state).await;
            let _ = tx.send(event).await;
        }
    });
}

async fn generate_mock_event(counter: u64, state: &Arc<Mutex<MonitorState>>) -> SyscallEvent {
    let syscall_types = [SyscallType::Openat, SyscallType::Write, SyscallType::Connect];
    let processes = ["chrome", "firefox", "code", "node", "python", "cargo"];
    
    let idx = (counter % 3) as usize;
    let process_idx = (counter % processes.len() as u64) as usize;
    
    let syscall_type = syscall_types[idx].clone();
    let comm = processes[process_idx].to_string();
    let pid = 1000 + (counter % 1000) as u32;
    
    let (filename, write_count, ip, port) = match syscall_type {
        SyscallType::Openat => {
            let files = ["/etc/passwd", "/var/log/syslog", "/home/user/file.txt", "/tmp/data.json", "/etc/shadow"];
            let file_idx = (counter % files.len() as u64) as usize;
            (Some(files[file_idx].to_string()), None, None, None)
        }
        SyscallType::Write => {
            (None, Some((counter % 4096) as u32), None, None)
        }
        SyscallType::Connect => {
            let ips = ["192.168.1.1", "8.8.8.8", "10.0.0.1", "172.16.0.1"];
            let ip_idx = (counter % ips.len() as u64) as usize;
            (None, None, Some(ips[ip_idx].to_string()), Some(8080 + (counter % 1000) as u16))
        }
    };

    let event_type = check_blocking(&syscall_type, &filename, &ip, state).await;

    SyscallEvent {
        timestamp: std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos() as u64,
        pid,
        syscall_type,
        comm,
        filename,
        write_count,
        ip,
        port,
        event_type,
    }
}

async fn check_blocking(
    syscall_type: &SyscallType,
    filename: &Option<String>,
    ip: &Option<String>,
    state: &Arc<Mutex<MonitorState>>,
) -> EventType {
    let state_guard = state.lock().unwrap();
    
    if !state_guard.blocking_enabled {
        return EventType::Syscall;
    }
    
    match syscall_type {
        SyscallType::Openat => {
            if let Some(fname) = filename {
                for rule in state_guard.file_rules.values() {
                    if rule.enabled && fname.contains(&rule.pattern) {
                        return EventType::Block;
                    }
                }
            }
        }
        SyscallType::Connect => {
            if let Some(addr) = ip {
                for rule in state_guard.ip_rules.values() {
                    if rule.enabled && addr == &rule.ip {
                        return EventType::Block;
                    }
                }
            }
        }
        _ => {}
    }
    
    EventType::Syscall
}

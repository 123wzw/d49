use bytes::BytesMut;
use std::sync::{Arc, Mutex};
use tokio::sync::mpsc;
use tokio::time::{interval, Duration};

#[repr(C)]
#[derive(Debug, Clone)]
pub enum SyscallType {
    Openat,
    Write,
    Connect,
}

#[repr(C)]
#[derive(Debug, Clone)]
pub struct SyscallEvent {
    pub timestamp: u64,
    pub pid: u32,
    pub syscall_type: SyscallType,
    pub comm: String,
    pub filename: Option<String>,
    pub write_count: Option<u32>,
    pub ip: Option<String>,
    pub port: Option<u16>,
}

unsafe impl Send for SyscallEvent {}
unsafe impl Sync for SyscallEvent {}

pub struct EbpfMonitor {
    is_running: Arc<Mutex<bool>>,
}

impl EbpfMonitor {
    pub fn new() -> Self {
        EbpfMonitor {
            is_running: Arc::new(Mutex::new(false)),
        }
    }

    pub async fn start(&self, tx: mpsc::Sender<SyscallEvent>) -> Result<(), Box<dyn std::error::Error>> {
        let mut is_running = self.is_running.lock().unwrap();
        if *is_running {
            return Err("Monitor is already running".into());
        }
        *is_running = true;
        drop(is_running);

        let is_running_clone = self.is_running.clone();
        
        tokio::spawn(async move {
            let mut counter = 0u64;
            let mut interval = interval(Duration::from_millis(100));
            
            loop {
                {
                    let running = is_running_clone.lock().unwrap();
                    if !*running {
                        break;
                    }
                }
                
                interval.tick().await;
                counter += 1;
                
                let event = Self::generate_mock_event(counter);
                let _ = tx.send(event).await;
            }
        });

        Ok(())
    }

    fn generate_mock_event(counter: u64) -> SyscallEvent {
        let syscall_types = [SyscallType::Openat, SyscallType::Write, SyscallType::Connect];
        let processes = ["chrome", "firefox", "code", "node", "python", "cargo"];
        
        let idx = (counter % 3) as usize;
        let process_idx = (counter % processes.len() as u64) as usize;
        
        let syscall_type = syscall_types[idx].clone();
        let comm = processes[process_idx].to_string();
        let pid = 1000 + (counter % 1000) as u32;
        
        let (filename, write_count, ip, port) = match syscall_type {
            SyscallType::Openat => {
                let files = ["/etc/passwd", "/var/log/syslog", "/home/user/file.txt", "/tmp/data.json"];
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
        }
    }

    pub fn stop(&self) -> Result<(), Box<dyn std::error::Error>> {
        let mut is_running = self.is_running.lock().unwrap();
        *is_running = false;
        Ok(())
    }
}

impl Default for EbpfMonitor {
    fn default() -> Self {
        Self::new()
    }
}

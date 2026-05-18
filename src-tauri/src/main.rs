#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]

#[cfg(target_os = "linux")]
use ipc_client::{EbpfClient, SyscallEvent};
use serde::Serialize;
use std::sync::Arc;
use tokio::sync::{mpsc, Mutex};

#[derive(Serialize, Clone)]
struct FrontendEvent {
    id: u64,
    timestamp: String,
    pid: u32,
    process_name: String,
    syscall_type: String,
    path: Option<String>,
    ip: Option<String>,
    port: Option<u32>,
    is_blocked: bool,
}

#[derive(Serialize, Clone)]
pub struct FileRule {
    pub id: u32,
    pub pattern: String,
    pub enabled: bool,
}

#[derive(Serialize, Clone)]
pub struct IpRule {
    pub id: u32,
    pub ip: String,
    pub netmask: u32,
    pub enabled: bool,
}

#[cfg(target_os = "linux")]
struct AppState {
    client: Option<EbpfClient>,
    is_monitoring: bool,
    event_counter: u64,
}

#[cfg(not(target_os = "linux"))]
struct AppState {
    is_monitoring: bool,
    event_counter: u64,
    file_rules: std::collections::HashMap<u32, FileRule>,
    ip_rules: std::collections::HashMap<u32, IpRule>,
    blocking_enabled: bool,
    next_file_id: u32,
    next_ip_id: u32,
}

#[cfg(target_os = "linux")]
impl Default for AppState {
    fn default() -> Self {
        AppState {
            client: None,
            is_monitoring: false,
            event_counter: 0,
        }
    }
}

#[cfg(not(target_os = "linux"))]
impl Default for AppState {
    fn default() -> Self {
        let mut file_rules = std::collections::HashMap::new();
        file_rules.insert(0, FileRule {
            id: 0,
            pattern: "/etc/shadow".to_string(),
            enabled: true,
        });
        
        AppState {
            is_monitoring: false,
            event_counter: 0,
            file_rules,
            ip_rules: std::collections::HashMap::new(),
            blocking_enabled: true,
            next_file_id: 1,
            next_ip_id: 0,
        }
    }
}

type State = Arc<Mutex<AppState>>;

#[tauri::command]
async fn start_monitoring(
    app_handle: tauri::AppHandle,
    state: tauri::State<'_, State>,
) -> Result<(), String> {
    let mut state_guard = state.lock().await;
    
    if state_guard.is_monitoring {
        return Err("Monitoring already started".to_string());
    }
    
    state_guard.is_monitoring = true;
    state_guard.event_counter = 0;
    drop(state_guard);
    
    let state_clone = state.inner().clone();
    
    tokio::spawn(async move {
        let mut counter = 0u64;
        loop {
            {
                let state_guard = state_clone.lock().await;
                if !state_guard.is_monitoring {
                    break;
                }
            }
            
            tokio::time::sleep(tokio::time::Duration::from_millis(100)).await;
            counter += 1;
            
            let event = generate_mock_event(counter, &state_clone).await;
            let _ = app_handle.emit("syscall-event", event);
        }
    });
    
    Ok(())
}

#[tauri::command]
async fn stop_monitoring(state: tauri::State<'_, State>) -> Result<(), String> {
    let mut state_guard = state.lock().await;
    state_guard.is_monitoring = false;
    Ok(())
}

#[tauri::command]
async fn add_file_rule(
    pattern: String,
    state: tauri::State<'_, State>,
) -> Result<(), String> {
    let mut state_guard = state.lock().await;
    
    let id = state_guard.next_file_id;
    state_guard.file_rules.insert(id, FileRule {
        id,
        pattern,
        enabled: true,
    });
    state_guard.next_file_id += 1;
    
    Ok(())
}

#[tauri::command]
async fn remove_file_rule(
    id: u32,
    state: tauri::State<'_, State>,
) -> Result<(), String> {
    let mut state_guard = state.lock().await;
    state_guard.file_rules.remove(&id);
    Ok(())
}

#[tauri::command]
async fn add_ip_rule(
    ip: String,
    netmask: u32,
    state: tauri::State<'_, State>,
) -> Result<(), String> {
    let mut state_guard = state.lock().await;
    
    let id = state_guard.next_ip_id;
    state_guard.ip_rules.insert(id, IpRule {
        id,
        ip,
        netmask,
        enabled: true,
    });
    state_guard.next_ip_id += 1;
    
    Ok(())
}

#[tauri::command]
async fn remove_ip_rule(
    id: u32,
    state: tauri::State<'_, State>,
) -> Result<(), String> {
    let mut state_guard = state.lock().await;
    state_guard.ip_rules.remove(&id);
    Ok(())
}

#[tauri::command]
async fn list_rules(
    state: tauri::State<'_, State>,
) -> Result<(Vec<FileRule>, Vec<IpRule>, bool), String> {
    let state_guard = state.lock().await;
    
    let file_rules: Vec<FileRule> = state_guard.file_rules.values().cloned().collect();
    let ip_rules: Vec<IpRule> = state_guard.ip_rules.values().cloned().collect();
    
    Ok((file_rules, ip_rules, state_guard.blocking_enabled))
}

#[tauri::command]
async fn enable_blocking(
    enabled: bool,
    state: tauri::State<'_, State>,
) -> Result<(), String> {
    let mut state_guard = state.lock().await;
    state_guard.blocking_enabled = enabled;
    Ok(())
}

async fn generate_mock_event(counter: u64, state: &Arc<Mutex<AppState>>) -> FrontendEvent {
    let syscall_types = ["openat", "write", "connect"];
    let processes = ["chrome", "firefox", "code", "node", "python", "cargo"];
    
    let idx = (counter % 3) as usize;
    let process_idx = (counter % processes.len() as u64) as usize;
    
    let syscall_type = syscall_types[idx].to_string();
    let comm = processes[process_idx].to_string();
    let pid = 1000 + (counter % 1000) as u32;
    
    let (path, ip, port) = match idx {
        0 => {
            let files = ["/etc/passwd", "/var/log/syslog", "/home/user/file.txt", "/tmp/data.json", "/etc/shadow"];
            let file_idx = (counter % files.len() as u64) as usize;
            (Some(files[file_idx].to_string()), None, None)
        }
        1 => (None, None, None),
        2 => {
            let ips = ["192.168.1.1", "8.8.8.8", "10.0.0.1", "172.16.0.1"];
            let ip_idx = (counter % ips.len() as u64) as usize;
            (None, Some(ips[ip_idx].to_string()), Some(8080 + (counter % 1000) as u32))
        }
        _ => (None, None, None),
    };

    let is_blocked = check_blocking(&syscall_type, &path, &ip, state).await;

    FrontendEvent {
        id: counter,
        timestamp: chrono::Local::now().format("%Y-%m-%d %H:%M:%S%.3f").to_string(),
        pid,
        process_name: comm,
        syscall_type,
        path,
        ip,
        port,
        is_blocked,
    }
}

async fn check_blocking(
    syscall_type: &str,
    path: &Option<String>,
    ip: &Option<String>,
    state: &Arc<Mutex<AppState>>,
) -> bool {
    let state_guard = state.lock().await;
    
    if !state_guard.blocking_enabled {
        return false;
    }
    
    match syscall_type {
        "openat" => {
            if let Some(fname) = path {
                for rule in state_guard.file_rules.values() {
                    if rule.enabled && fname.contains(&rule.pattern) {
                        return true;
                    }
                }
            }
        }
        "connect" => {
            if let Some(addr) = ip {
                for rule in state_guard.ip_rules.values() {
                    if rule.enabled && addr == &rule.ip {
                        return true;
                    }
                }
            }
        }
        _ => {}
    }
    
    false
}

#[cfg_attr(mobile, tauri::mobile_entry_point)]
pub fn run() {
    let state = Arc::new(Mutex::new(AppState::default()));
    
    tauri::Builder::default()
        .plugin(tauri_plugin_shell::init())
        .manage(state)
        .invoke_handler(tauri::generate_handler![
            start_monitoring,
            stop_monitoring,
            add_file_rule,
            remove_file_rule,
            add_ip_rule,
            remove_ip_rule,
            list_rules,
            enable_blocking
        ])
        .run(tauri::generate_context!())
        .expect("error while running tauri application");
}

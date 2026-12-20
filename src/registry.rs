use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::env;
use std::fs::{self, File, OpenOptions};
use std::io::{self, Read, Write};
use std::os::unix::io::AsRawFd;
use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct SessionInfo {
    #[serde(rename = "type")]
    pub session_type: String,
    pub id: Option<String>,
    pub pid: Option<i32>,
    pub label: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub dead_type: Option<String>,
}

impl SessionInfo {
    pub fn orphan() -> Self {
        Self {
            session_type: "orphan".to_string(),
            id: None,
            pid: None,
            label: "orphan".to_string(),
            dead_type: None,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct ProjectInfo {
    pub name: String,
    pub root: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RegistryEntry {
    pub id: String,
    pub name: String,
    pub pid: i32,
    #[serde(default)]
    pub pgid: Option<i32>,
    #[serde(default)]
    pub starttime: Option<u64>,
    #[serde(default)]
    pub command: Vec<String>,
    #[serde(default)]
    pub cmdline: String,
    #[serde(default)]
    pub cwd: String,
    #[serde(default)]
    pub project: Option<ProjectInfo>,
    #[serde(default)]
    pub port: Option<u16>,
    #[serde(default)]
    pub log_path: Option<String>,
    #[serde(default)]
    pub started_at: Option<f64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub stopped_at: Option<f64>,
    #[serde(default)]
    pub session: Option<SessionInfo>,
    #[serde(default = "default_status")]
    pub status: String,
}

fn default_status() -> String {
    "running".to_string()
}

fn default_version() -> u32 {
    1
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Registry {
    #[serde(default = "default_version")]
    pub version: u32,
    #[serde(default)]
    pub processes: BTreeMap<String, RegistryEntry>,
}

impl Default for Registry {
    fn default() -> Self {
        Self {
            version: 1,
            processes: BTreeMap::new(),
        }
    }
}

pub fn home_dir() -> PathBuf {
    env::var_os("HOME")
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from("/data/data/com.termux/files/home"))
}

pub fn get_data_dir() -> PathBuf {
    if let Some(override_dir) = env::var_os("DEVCTL_DATA_DIR") {
        if !override_dir.is_empty() {
            return PathBuf::from(override_dir);
        }
    }
    let base = env::var_os("XDG_DATA_HOME")
        .filter(|v| !v.is_empty())
        .map(PathBuf::from)
        .unwrap_or_else(|| home_dir().join(".local").join("share"));
    base.join("devctl")
}

pub fn get_registry_path() -> PathBuf {
    get_data_dir().join("registry.json")
}

pub fn get_lock_path() -> PathBuf {
    get_data_dir().join("registry.lock")
}

pub fn get_logs_dir() -> PathBuf {
    get_data_dir().join("logs")
}

pub fn ensure_data_dirs() -> io::Result<()> {
    fs::create_dir_all(get_data_dir())?;
    fs::create_dir_all(get_logs_dir())?;
    Ok(())
}

/// Exclusive advisory flock guard on `registry.lock`.
pub struct RegistryLock {
    file: File,
}

impl RegistryLock {
    pub fn acquire() -> io::Result<Self> {
        ensure_data_dirs()?;
        let lock_path = get_lock_path();
        let file = OpenOptions::new()
            .create(true)
            .read(true)
            .write(true)
            .truncate(false)
            .open(lock_path)?;
        let fd = file.as_raw_fd();
        loop {
            let rc = unsafe { libc::flock(fd, libc::LOCK_EX) };
            if rc == 0 {
                break;
            }
            let err = io::Error::last_os_error();
            if err.kind() == io::ErrorKind::Interrupted {
                continue;
            }
            return Err(err);
        }
        Ok(Self { file })
    }
}

impl Drop for RegistryLock {
    fn drop(&mut self) {
        let fd = self.file.as_raw_fd();
        unsafe {
            libc::flock(fd, libc::LOCK_UN);
        }
    }
}

pub fn load_registry_unlocked() -> Registry {
    let reg_path = get_registry_path();
    let Ok(raw) = fs::read_to_string(&reg_path) else {
        return Registry::default();
    };
    serde_json::from_str::<Registry>(&raw).unwrap_or_default()
}

pub fn save_registry_unlocked(data: &Registry) -> io::Result<()> {
    ensure_data_dirs()?;
    let reg_path = get_registry_path();
    let tmp_name = format!("registry.json.tmp.{}", std::process::id());
    let tmp_path = reg_path
        .parent()
        .unwrap_or_else(|| Path::new("."))
        .join(tmp_name);
    let mut json = serde_json::to_string_pretty(data)
        .map_err(|e| io::Error::new(io::ErrorKind::Other, e))?;
    json.push('\n');
    {
        let mut f = File::create(&tmp_path)?;
        f.write_all(json.as_bytes())?;
        f.sync_all()?;
    }
    fs::rename(&tmp_path, &reg_path)?;
    Ok(())
}

pub fn now_epoch_secs() -> f64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs_f64())
        .unwrap_or(0.0)
}

pub fn gen_hex_id() -> String {
    let mut buf = [0u8; 4];
    if let Ok(mut f) = File::open("/dev/urandom") {
        if f.read_exact(&mut buf).is_ok() {
            return format!(
                "{:02x}{:02x}{:02x}{:02x}",
                buf[0], buf[1], buf[2], buf[3]
            );
        }
    }
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.subsec_nanos())
        .unwrap_or(0);
    let mix = nanos ^ (std::process::id().wrapping_mul(2654435761));
    format!("{:08x}", mix)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::Mutex;

    // Serialize tests that mutate DEVCTL_DATA_DIR env var.
    pub static ENV_LOCK: Mutex<()> = Mutex::new(());

    #[test]
    fn test_registry_atomic_roundtrip() {
        let _guard = ENV_LOCK.lock().unwrap();
        let tmp = std::env::temp_dir().join(format!("devctl_test_reg_{}", std::process::id()));
        let _ = fs::remove_dir_all(&tmp);
        fs::create_dir_all(&tmp).unwrap();
        unsafe {
            env::set_var("DEVCTL_DATA_DIR", &tmp);
        }

        {
            let _lock = RegistryLock::acquire().unwrap();
            let mut reg = load_registry_unlocked();
            reg.processes.insert(
                "abc12345".to_string(),
                RegistryEntry {
                    id: "abc12345".to_string(),
                    name: "test".to_string(),
                    pid: 123,
                    pgid: Some(123),
                    starttime: Some(999),
                    command: vec!["python3".to_string()],
                    cmdline: "python3".to_string(),
                    cwd: "/tmp".to_string(),
                    project: None,
                    port: None,
                    log_path: None,
                    started_at: Some(1.0),
                    stopped_at: None,
                    session: None,
                    status: "running".to_string(),
                },
            );
            save_registry_unlocked(&reg).unwrap();
            let loaded = load_registry_unlocked();
            assert!(loaded.processes.contains_key("abc12345"));
            assert_eq!(loaded.processes["abc12345"].pid, 123);
        }

        unsafe {
            env::remove_var("DEVCTL_DATA_DIR");
        }
        let _ = fs::remove_dir_all(&tmp);
    }
}

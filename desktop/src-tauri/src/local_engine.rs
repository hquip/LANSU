use serde::Serialize;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::Mutex;
use std::time::{Duration, Instant};

#[cfg(target_os = "windows")]
use std::os::windows::process::CommandExt;

#[cfg(target_os = "windows")]
const CREATE_NO_WINDOW: u32 = 0x0800_0000;

#[derive(Debug, Clone, Serialize)]
pub struct LocalEngineStatus {
    pub running: bool,
    pub managed: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub pid: Option<u32>,
    pub url: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub binary_path: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub data_dir: Option<String>,
}

pub struct LocalEngineState {
    inner: Mutex<Option<ManagedEngine>>,
}

struct ManagedEngine {
    child: Child,
    port: u16,
    binary_path: String,
    data_dir: String,
}

impl Default for LocalEngineState {
    fn default() -> Self {
        Self {
            inner: Mutex::new(None),
        }
    }
}

fn find_default_binary() -> Option<PathBuf> {
    let exe_name = if cfg!(target_os = "windows") {
        "lansu.exe"
    } else {
        "lansu"
    };
    let mut candidates = Vec::new();
    if let Ok(cur) = std::env::current_exe() {
        if let Some(dir) = cur.parent() {
            candidates.push(dir.join(exe_name));
            if let Some(p1) = dir.parent() {
                candidates.push(p1.join(exe_name));
                candidates.push(p1.join("windows-amd64").join(exe_name));
                candidates.push(p1.join("dist").join("windows-amd64").join(exe_name));
                if let Some(p2) = p1.parent() {
                    candidates.push(p2.join(exe_name));
                    candidates.push(p2.join("dist").join("windows-amd64").join(exe_name));
                }
            }
        }
    }
    if let Ok(cwd) = std::env::current_dir() {
        candidates.push(cwd.join(exe_name));
        candidates.push(cwd.join("dist").join("windows-amd64").join(exe_name));
    }
    candidates.into_iter().find(|p| p.is_file())
}

async fn probe_local_health(port: u16) -> bool {
    let url = format!("http://127.0.0.1:{port}/api/health");
    let client = match reqwest::Client::builder()
        .timeout(Duration::from_secs(2))
        .no_proxy()
        .build()
    {
        Ok(c) => c,
        Err(_) => return false,
    };
    matches!(client.get(url).send().await, Ok(r) if r.status().is_success())
}

impl LocalEngineState {
    pub async fn status(&self, default_port: u16) -> LocalEngineStatus {
        let mut port = default_port;
        let mut managed = false;
        let mut pid = None;
        let mut binary_path = None;
        let mut data_dir = None;

        if let Ok(mut guard) = self.inner.lock() {
            if let Some(eng) = guard.as_mut() {
                match eng.child.try_wait() {
                    Ok(Some(_)) => {
                        *guard = None;
                    }
                    _ => {
                        managed = true;
                        pid = Some(eng.child.id());
                        port = eng.port;
                        binary_path = Some(eng.binary_path.clone());
                        data_dir = Some(eng.data_dir.clone());
                    }
                }
            }
        }

        let running = probe_local_health(port).await || managed;
        LocalEngineStatus {
            running,
            managed,
            pid,
            url: format!("http://127.0.0.1:{port}"),
            binary_path,
            data_dir,
        }
    }

    pub async fn start(
        &self,
        binary_path_arg: &str,
        data_dir_arg: &str,
        port: u16,
    ) -> Result<LocalEngineStatus, String> {
        let port = if port == 0 { 18790 } else { port };
        if probe_local_health(port).await {
            return Ok(self.status(port).await);
        }

        let bin = if !binary_path_arg.trim().is_empty() {
            PathBuf::from(binary_path_arg.trim())
        } else {
            find_default_binary().ok_or_else(|| {
                "未自动找到本地 lansu.exe，请在输入框填写 lansu 可执行文件的完整路径".to_string()
            })?
        };
        if !bin.is_file() {
            return Err(format!("找不到本地引擎二进制：{}", bin.display()));
        }

        let data_dir = if !data_dir_arg.trim().is_empty() {
            PathBuf::from(data_dir_arg.trim())
        } else {
            bin.parent()
                .unwrap_or_else(|| Path::new("."))
                .join("data")
        };
        let _ = std::fs::create_dir_all(&data_dir);

        let mut cmd = Command::new(&bin);
        cmd.arg("-addr")
            .arg(format!("127.0.0.1:{port}"))
            .arg("-data")
            .arg(&data_dir)
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null());
        if let Some(dir) = bin.parent() {
            cmd.current_dir(dir);
        }
        #[cfg(target_os = "windows")]
        {
            cmd.creation_flags(CREATE_NO_WINDOW);
        }

        let child = cmd
            .spawn()
            .map_err(|e| format!("拉起本地引擎失败: {e}"))?;
        let pid = child.id();

        if let Ok(mut guard) = self.inner.lock() {
            *guard = Some(ManagedEngine {
                child,
                port,
                binary_path: bin.display().to_string(),
                data_dir: data_dir.display().to_string(),
            });
        }

        let deadline = Instant::now() + Duration::from_secs(12);
        while Instant::now() < deadline {
            if probe_local_health(port).await {
                break;
            }
            tokio::time::sleep(Duration::from_millis(400)).await;
        }

        let mut st = self.status(port).await;
        if st.pid.is_none() {
            st.pid = Some(pid);
        }
        Ok(st)
    }

    pub async fn stop(&self) -> LocalEngineStatus {
        let mut port = 18790;
        if let Ok(mut guard) = self.inner.lock() {
            if let Some(mut eng) = guard.take() {
                port = eng.port;
                let _ = eng.child.kill();
                let _ = eng.child.wait();
            }
        }
        self.status(port).await
    }

    pub fn shutdown_sync(&self) {
        if let Ok(mut guard) = self.inner.lock() {
            if let Some(mut eng) = guard.take() {
                let _ = eng.child.kill();
                let _ = eng.child.wait();
            }
        }
    }
}

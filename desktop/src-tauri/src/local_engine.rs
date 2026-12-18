use serde::Serialize;
use std::fs::File;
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
                // Prefer fresh windows-amd64 build or dist/lansu.exe
                candidates.push(p1.join("windows-amd64").join(exe_name));
                candidates.push(p1.join(exe_name));
                candidates.push(p1.join("dist").join("windows-amd64").join(exe_name));
                candidates.push(p1.join("dist").join(exe_name));
                if let Some(p2) = p1.parent() {
                    candidates.push(p2.join("dist").join("windows-amd64").join(exe_name));
                    candidates.push(p2.join("dist").join(exe_name));
                    candidates.push(p2.join(exe_name));
                }
            }
        }
    }
    if let Ok(cwd) = std::env::current_dir() {
        candidates.push(cwd.join("dist").join("windows-amd64").join(exe_name));
        candidates.push(cwd.join("dist").join(exe_name));
        candidates.push(cwd.join(exe_name));
    }
    candidates.into_iter().find(|p| p.is_file())
}

fn find_project_root(binary: &Path) -> Option<PathBuf> {
    let mut seeds = Vec::new();
    if let Some(parent) = binary.parent() {
        seeds.push(parent.to_path_buf());
    }
    if let Ok(cur) = std::env::current_exe() {
        if let Some(parent) = cur.parent() {
            seeds.push(parent.to_path_buf());
        }
    }
    if let Ok(cwd) = std::env::current_dir() {
        seeds.push(cwd);
    }

    for seed in seeds {
        let mut cur = Some(seed.as_path());
        for _ in 0..5 {
            let Some(dir) = cur else { break };
            if dir.join("start-local.ps1").is_file() || dir.join("config.json").is_file() {
                return Some(dir.to_path_buf());
            }
            cur = dir.parent();
        }
    }
    None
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

fn read_log_tail(path: &Path, max_lines: usize) -> String {
    let Ok(content) = std::fs::read_to_string(path) else {
        return String::new();
    };
    let lines: Vec<&str> = content
        .lines()
        .map(str::trim)
        .filter(|l| !l.is_empty())
        .collect();
    let start = lines.len().saturating_sub(max_lines);
    lines[start..].join(" | ")
}

#[cfg(target_os = "windows")]
fn is_local_pg_already_listening(project_root: &Path) -> bool {
    let cfg_path = project_root.join("config.json");
    let Ok(raw) = std::fs::read_to_string(&cfg_path) else {
        return false;
    };
    let Ok(v) = serde_json::from_str::<serde_json::Value>(&raw) else {
        return false;
    };
    let host = v
        .pointer("/database/host")
        .and_then(|x| x.as_str())
        .unwrap_or("");
    let port = v
        .pointer("/database/port")
        .and_then(|x| x.as_u64())
        .unwrap_or(0);
    if (host != "127.0.0.1" && host != "localhost") || port == 0 || port > 65535 {
        return false;
    }
    let addr = std::net::SocketAddr::from(([127, 0, 0, 1], port as u16));
    std::net::TcpStream::connect_timeout(&addr, Duration::from_millis(350)).is_ok()
}

#[cfg(target_os = "windows")]
async fn prepare_local_runtime(
    project_root: PathBuf,
    binary: PathBuf,
    data_dir: PathBuf,
    port: u16,
) -> Result<bool, String> {
    // Fast path: if local PostgreSQL in config.json is already listening on loopback,
    // skip the PowerShell/WSL prepare script completely so startup takes ~1 second.
    if is_local_pg_already_listening(&project_root) {
        return Ok(false);
    }

    let script = project_root.join("start-local.ps1");
    if !script.is_file() {
        return Ok(false);
    }
    let listen_addr = format!("127.0.0.1:{port}");
    let prepare_log_path = data_dir.join("runtime").join("desktop-prepare.log");
    tokio::task::spawn_blocking(move || {
        // CRITICAL: NEVER use Stdio::piped() + Command::output() here!
        // start-local.ps1 spawns a long-lived `wsl.exe` child running PostgreSQL;
        // on Windows, child processes inherit stdout/stderr pipe handles, causing
        // Command::output() to deadlock FOREVER waiting for EOF even after
        // powershell.exe has already exited with code 0.
        // Redirecting to a log file + polling child.try_wait() only waits on
        // powershell.exe itself and returns immediately when it exits.
        let log_file = File::create(&prepare_log_path).ok();
        let stdout_stdio = log_file
            .as_ref()
            .and_then(|f| f.try_clone().ok())
            .map(Stdio::from)
            .unwrap_or_else(Stdio::null);
        let stderr_stdio = log_file
            .map(Stdio::from)
            .unwrap_or_else(Stdio::null);

        let mut cmd = Command::new("powershell.exe");
        cmd.arg("-NoProfile")
            .arg("-ExecutionPolicy")
            .arg("Bypass")
            .arg("-File")
            .arg(&script)
            .arg("-PrepareOnly")
            .arg("-ListenAddress")
            .arg(&listen_addr)
            .arg("-DataDirectory")
            .arg(&data_dir)
            .arg("-ExecutablePath")
            .arg(&binary)
            .current_dir(&project_root)
            .stdin(Stdio::null())
            .stdout(stdout_stdio)
            .stderr(stderr_stdio)
            .creation_flags(CREATE_NO_WINDOW);

        let mut child = cmd
            .spawn()
            .map_err(|e| format!("无法执行本地数据库准备脚本 start-local.ps1: {e}"))?;

        let deadline = Instant::now() + Duration::from_secs(45);
        let status = loop {
            match child.try_wait() {
                Ok(Some(st)) => break st,
                Ok(None) => {
                    if Instant::now() >= deadline {
                        let _ = child.kill();
                        let _ = child.wait();
                        let detail = read_log_tail(&prepare_log_path, 4);
                        return Err(format!(
                            "本地 PostgreSQL 启动超过 45 秒超时{}",
                            if detail.is_empty() {
                                "，请检查 data/runtime/postgres.stderr.log".to_string()
                            } else {
                                format!(": {detail}")
                            }
                        ));
                    }
                    std::thread::sleep(Duration::from_millis(200));
                }
                Err(e) => return Err(format!("等待 start-local.ps1 失败: {e}")),
            }
        };

        let code = status.code().unwrap_or(-1);
        if code == 10 {
            // Exit code 10 means LANSU is already running at this port.
            return Ok(true);
        }
        if code == 0 {
            return Ok(false);
        }
        let detail = read_log_tail(&prepare_log_path, 5);
        Err(format!(
            "本地 PostgreSQL/运行环境初始化失败 (exit={code}): {}",
            if detail.is_empty() {
                "请检查 data/runtime/postgres.stderr.log".to_string()
            } else {
                detail.chars().take(280).collect::<String>()
            }
        ))
    })
    .await
    .map_err(|e| format!("等待本地数据库准备任务失败: {e}"))?
}

#[cfg(not(target_os = "windows"))]
async fn prepare_local_runtime(
    _project_root: PathBuf,
    _binary: PathBuf,
    _data_dir: PathBuf,
    _port: u16,
) -> Result<bool, String> {
    Ok(false)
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

        let running = probe_local_health(port).await;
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
                "未自动找到本地 lansu.exe，请在输入框填写 lansu.exe 的完整路径".to_string()
            })?
        };
        if !bin.is_file() {
            return Err(format!("找不到本地引擎二进制：{}", bin.display()));
        }

        let project_root = find_project_root(&bin);
        let data_dir = if !data_dir_arg.trim().is_empty() {
            PathBuf::from(data_dir_arg.trim())
        } else if let Some(ref root) = project_root {
            root.join("data")
        } else {
            bin.parent()
                .unwrap_or_else(|| Path::new("."))
                .join("data")
        };
        let runtime_dir = data_dir.join("runtime");
        let _ = std::fs::create_dir_all(&runtime_dir);

        // Start local WSL PostgreSQL / resolve Windows Hyper-V excluded ports if start-local.ps1 exists.
        if let Some(ref root) = project_root {
            let already_up =
                prepare_local_runtime(root.clone(), bin.clone(), data_dir.clone(), port).await?;
            if already_up || probe_local_health(port).await {
                return Ok(self.status(port).await);
            }
        }

        let stdout_log_path = runtime_dir.join("desktop-lansu.stdout.log");
        let stderr_log_path = runtime_dir.join("desktop-lansu.stderr.log");
        let stdout_stdio = File::create(&stdout_log_path)
            .map(Stdio::from)
            .unwrap_or_else(|_| Stdio::null());
        let stderr_stdio = File::create(&stderr_log_path)
            .map(Stdio::from)
            .unwrap_or_else(|_| Stdio::null());

        let mut cmd = Command::new(&bin);
        cmd.arg(format!("-addr=127.0.0.1:{port}"))
            .arg(format!("-data={}", data_dir.display()))
            .arg("-proxy=")
            .stdin(Stdio::null())
            .stdout(stdout_stdio)
            .stderr(stderr_stdio);

        if let Some(ref root) = project_root {
            cmd.current_dir(root);
            let cfg_file = root.join("config.json");
            if cfg_file.is_file() && std::env::var_os("LANSU_CONFIG").is_none() {
                cmd.env("LANSU_CONFIG", &cfg_file);
            }
            let skills_dir = root.join("skills");
            if skills_dir.is_dir() && std::env::var_os("LANSU_SKILL_DIR").is_none() {
                cmd.env("LANSU_SKILL_DIR", &skills_dir);
            }
        } else if let Some(dir) = bin.parent() {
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

        let deadline = Instant::now() + Duration::from_secs(20);
        while Instant::now() < deadline {
            if probe_local_health(port).await {
                let mut st = self.status(port).await;
                if st.pid.is_none() {
                    st.pid = Some(pid);
                }
                return Ok(st);
            }

            let exited = {
                if let Ok(mut guard) = self.inner.lock() {
                    if let Some(eng) = guard.as_mut() {
                        match eng.child.try_wait() {
                            Ok(Some(status)) => {
                                *guard = None;
                                Some(status.code().unwrap_or(-1))
                            }
                            _ => None,
                        }
                    } else {
                        Some(-1)
                    }
                } else {
                    None
                }
            };

            if let Some(code) = exited {
                let tail = read_log_tail(&stderr_log_path, 4);
                return Err(if tail.is_empty() {
                    format!("本地 lansu.exe 启动后立即退出 (code={code})，请查看 {}", stderr_log_path.display())
                } else {
                    format!("本地 lansu.exe 启动失败 (code={code}): {tail}")
                });
            }

            tokio::time::sleep(Duration::from_millis(400)).await;
        }

        let tail = read_log_tail(&stderr_log_path, 4);
        Err(if tail.is_empty() {
            format!("本地引擎在 20 秒内未就绪，请检查日志：{}", stderr_log_path.display())
        } else {
            format!("本地引擎未就绪: {tail}")
        })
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

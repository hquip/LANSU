use serde::{Deserialize, Serialize};
use std::fs;
use std::path::PathBuf;
use tauri::{AppHandle, Manager};

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DesktopServerProfile {
    pub id: String,
    pub name: String,
    pub url: String,
    pub kind: String, // "cloud" | "local"
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub local_binary_path: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub local_data_dir: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DesktopConfig {
    pub servers: Vec<DesktopServerProfile>,
    pub active_server_id: String,
}

impl Default for DesktopConfig {
    fn default() -> Self {
        Self {
            servers: vec![
                DesktopServerProfile {
                    id: "cloud-default".to_string(),
                    name: "云端主站".to_string(),
                    url: "https://agent.bai.edu.kg".to_string(),
                    kind: "cloud".to_string(),
                    local_binary_path: None,
                    local_data_dir: None,
                },
                DesktopServerProfile {
                    id: "local-default".to_string(),
                    name: "本地实例".to_string(),
                    url: "http://127.0.0.1:18790".to_string(),
                    kind: "local".to_string(),
                    local_binary_path: None,
                    local_data_dir: None,
                },
            ],
            active_server_id: "cloud-default".to_string(),
        }
    }
}

pub fn config_path(app: &AppHandle) -> Result<PathBuf, String> {
    let dir = app
        .path()
        .app_config_dir()
        .map_err(|e| format!("无法获取配置目录: {e}"))?;
    fs::create_dir_all(&dir).map_err(|e| format!("创建配置目录失败: {e}"))?;
    Ok(dir.join("desktop-config.json"))
}

pub fn load_config(app: &AppHandle) -> DesktopConfig {
    let Ok(path) = config_path(app) else {
        return DesktopConfig::default();
    };
    let Ok(raw) = fs::read_to_string(&path) else {
        let def = DesktopConfig::default();
        let _ = save_config(app, &def);
        return def;
    };
    match serde_json::from_str::<DesktopConfig>(&raw) {
        Ok(mut cfg) if !cfg.servers.is_empty() => {
            if !cfg.servers.iter().any(|s| s.id == cfg.active_server_id) {
                cfg.active_server_id = cfg.servers[0].id.clone();
            }
            cfg
        }
        _ => DesktopConfig::default(),
    }
}

pub fn save_config(app: &AppHandle, cfg: &DesktopConfig) -> Result<(), String> {
    let path = config_path(app)?;
    let raw = serde_json::to_string_pretty(cfg).map_err(|e| format!("序列化配置失败: {e}"))?;
    fs::write(path, raw).map_err(|e| format!("写入配置失败: {e}"))
}

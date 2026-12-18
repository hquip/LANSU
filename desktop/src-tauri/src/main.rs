#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]

mod config;
mod cookies;
mod local_engine;
mod monitor;
mod tray;

use config::{load_config, save_config, DesktopConfig, DesktopServerProfile};
use cookies::{
    clear_auth_window_session, close_auth_window, extract_login_cookies, get_auth_window_url,
    open_auth_window, verify_extracted_cookies, CookieVerifyReport, ExtractedCookiesReport,
    OpenAuthWindowResult,
};
use local_engine::{LocalEngineState, LocalEngineStatus};
use monitor::{spawn_background_monitor, MonitorState};
use serde::Serialize;
use std::sync::Arc;
use std::time::{Duration, Instant};
use tauri::{AppHandle, State, WindowEvent};
use tauri_plugin_notification::NotificationExt;

#[derive(Serialize)]
struct HealthResult {
    ok: bool,
    status: u16,
    latency_ms: u64,
    #[serde(skip_serializing_if = "Option::is_none")]
    error: Option<String>,
}

#[tauri::command]
fn desktop_get_config(app: AppHandle) -> DesktopConfig {
    load_config(&app)
}

#[tauri::command]
fn desktop_save_config(
    app: AppHandle,
    servers: Vec<DesktopServerProfile>,
    active_server_id: String,
) -> Result<(), String> {
    let cfg = DesktopConfig {
        servers,
        active_server_id,
    };
    save_config(&app, &cfg)
}

#[tauri::command]
fn desktop_sync_session(
    app: AppHandle,
    monitor: State<'_, Arc<MonitorState>>,
    base_url: String,
    token: String,
    server_name: String,
) {
    monitor.update(base_url.clone(), token, server_name.clone());
    let label = if server_name.trim().is_empty() {
        base_url
    } else {
        server_name
    };
    tray::update_tray_tooltip(&app, &format!("LANSU · {label}"));
}

#[tauri::command]
async fn desktop_check_health(url: String) -> HealthResult {
    let target = format!("{}/api/health", url.trim().trim_end_matches('/'));
    let start = Instant::now();
    let is_local = target.contains("127.0.0.1") || target.contains("localhost");
    let mut builder = reqwest::Client::builder().timeout(Duration::from_secs(6));
    if is_local {
        builder = builder.no_proxy();
    }
    let client = match builder.build() {
        Ok(c) => c,
        Err(e) => {
            return HealthResult {
                ok: false,
                status: 0,
                latency_ms: start.elapsed().as_millis() as u64,
                error: Some(e.to_string()),
            };
        }
    };
    match client.get(&target).send().await {
        Ok(resp) => HealthResult {
            ok: resp.status().is_success(),
            status: resp.status().as_u16(),
            latency_ms: start.elapsed().as_millis() as u64,
            error: if resp.status().is_success() {
                None
            } else {
                Some(format!("HTTP {}", resp.status().as_u16()))
            },
        },
        Err(e) => HealthResult {
            ok: false,
            status: 0,
            latency_ms: start.elapsed().as_millis() as u64,
            error: Some(e.to_string()),
        },
    }
}

#[tauri::command]
async fn desktop_local_engine_status(
    engine: State<'_, Arc<LocalEngineState>>,
) -> Result<LocalEngineStatus, String> {
    Ok(engine.status(18790).await)
}

#[tauri::command]
async fn desktop_start_local_engine(
    engine: State<'_, Arc<LocalEngineState>>,
    binary_path: String,
    data_dir: String,
    port: u16,
) -> Result<LocalEngineStatus, String> {
    engine.start(&binary_path, &data_dir, port).await
}

#[tauri::command]
async fn desktop_stop_local_engine(
    engine: State<'_, Arc<LocalEngineState>>,
) -> Result<LocalEngineStatus, String> {
    Ok(engine.stop().await)
}

#[tauri::command]
fn desktop_open_auth_window(
    app: AppHandle,
    url: String,
    title: String,
) -> Result<OpenAuthWindowResult, String> {
    open_auth_window(&app, &url, &title)
}

#[tauri::command]
fn desktop_close_auth_window(app: AppHandle) -> Result<(), String> {
    close_auth_window(&app)
}

#[tauri::command]
fn desktop_clear_auth_window_cookies(app: AppHandle) -> Result<(), String> {
    clear_auth_window_session(&app)
}

#[tauri::command]
async fn desktop_verify_extracted_cookies(
    target_origin: String,
    cookie_header: String,
) -> Result<CookieVerifyReport, String> {
    verify_extracted_cookies(&target_origin, &cookie_header).await
}

#[tauri::command]
fn desktop_get_auth_window_url(app: AppHandle) -> Result<String, String> {
    get_auth_window_url(&app)
}

#[tauri::command]
fn desktop_extract_login_cookies(
    app: AppHandle,
    target_origin: String,
    extra_urls: Vec<String>,
) -> Result<ExtractedCookiesReport, String> {
    extract_login_cookies(&app, &target_origin, extra_urls)
}

#[tauri::command]
fn desktop_test_notification(app: AppHandle) -> Result<(), String> {
    app.notification()
        .builder()
        .title("LANSU 桌面工作台")
        .body("原生桌面通知已就绪：命中漏洞、待审批拦截或需要刷新 Cookie 时将自动弹出提醒。")
        .show()
        .map_err(|e| format!("发送通知失败: {e}"))
}

fn main() {
    let monitor_state = Arc::new(MonitorState::default());
    let local_engine = Arc::new(LocalEngineState::default());

    let monitor_for_setup = Arc::clone(&monitor_state);
    let engine_for_setup = Arc::clone(&local_engine);

    tauri::Builder::default()
        .plugin(tauri_plugin_notification::init())
        .manage(monitor_state)
        .manage(local_engine)
        .invoke_handler(tauri::generate_handler![
            desktop_get_config,
            desktop_save_config,
            desktop_sync_session,
            desktop_check_health,
            desktop_local_engine_status,
            desktop_start_local_engine,
            desktop_stop_local_engine,
            desktop_open_auth_window,
            desktop_close_auth_window,
            desktop_clear_auth_window_cookies,
            desktop_get_auth_window_url,
            desktop_extract_login_cookies,
            desktop_verify_extracted_cookies,
            desktop_test_notification,
        ])
        .setup(move |app| {
            tray::setup_tray(app.handle(), Arc::clone(&engine_for_setup))?;
            spawn_background_monitor(app.handle().clone(), Arc::clone(&monitor_for_setup));
            Ok(())
        })
        .on_window_event(|window, event| {
            // Closing the main window hides to system tray so background alert
            // monitoring keeps running; users exit explicitly via the tray menu.
            if window.label() == "main" {
                if let WindowEvent::CloseRequested { api, .. } = event {
                    api.prevent_close();
                    let _ = window.hide();
                }
            }
        })
        .run(tauri::generate_context!())
        .expect("error while running LANSU desktop application");
}

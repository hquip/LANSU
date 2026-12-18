use crate::local_engine::LocalEngineState;
use std::sync::Arc;
use tauri::{
    menu::{Menu, MenuItem, PredefinedMenuItem},
    tray::{MouseButton, MouseButtonState, TrayIconBuilder, TrayIconEvent},
    AppHandle, Emitter, Manager,
};

pub const TRAY_ID: &str = "lansu-tray";

pub fn focus_main_window(app: &AppHandle) {
    if let Some(win) = app.get_webview_window("main") {
        let _ = win.unminimize();
        let _ = win.show();
        let _ = win.set_focus();
    }
}

pub fn update_tray_tooltip(app: &AppHandle, text: &str) {
    if let Some(tray) = app.tray_by_id(TRAY_ID) {
        let _ = tray.set_tooltip(Some(text));
    }
}

pub fn setup_tray(app: &AppHandle, local_engine: Arc<LocalEngineState>) -> tauri::Result<()> {
    let show_item = MenuItem::with_id(app, "show", "显示主窗口", true, None::<&str>)?;
    let cookie_item = MenuItem::with_id(
        app,
        "cookie_sync",
        "内置登录窗 · 同步目标 Cookie",
        true,
        None::<&str>,
    )?;
    let switch_cloud = MenuItem::with_id(
        app,
        "switch_cloud",
        "切换至云端 (agent.bai.edu.kg)",
        true,
        None::<&str>,
    )?;
    let switch_local = MenuItem::with_id(
        app,
        "switch_local",
        "切换至本地 (127.0.0.1:18790)",
        true,
        None::<&str>,
    )?;
    let approvals_item = MenuItem::with_id(
        app,
        "approvals",
        "打开待审批拦截队列",
        true,
        None::<&str>,
    )?;
    let identities_item = MenuItem::with_id(
        app,
        "identities",
        "打开登录身份管理",
        true,
        None::<&str>,
    )?;
    let sep1 = PredefinedMenuItem::separator(app)?;
    let sep2 = PredefinedMenuItem::separator(app)?;
    let quit_item = MenuItem::with_id(app, "quit", "退出 LANSU", true, None::<&str>)?;

    let menu = Menu::with_items(
        app,
        &[
            &show_item,
            &cookie_item,
            &sep1,
            &switch_cloud,
            &switch_local,
            &approvals_item,
            &identities_item,
            &sep2,
            &quit_item,
        ],
    )?;

    let mut builder = TrayIconBuilder::with_id(TRAY_ID)
        .menu(&menu)
        .tooltip("LANSU 桌面工作台")
        .show_menu_on_left_click(false)
        .on_tray_icon_event(|tray, event| {
            if let TrayIconEvent::Click {
                button: MouseButton::Left,
                button_state: MouseButtonState::Up,
                ..
            } = event
            {
                focus_main_window(tray.app_handle());
            }
        })
        .on_menu_event(move |app, event| match event.id.as_ref() {
            "show" => focus_main_window(app),
            "cookie_sync" => {
                focus_main_window(app);
                let _ = app.emit("desktop:open-cookie-sync", serde_json::json!({}));
            }
            "switch_cloud" => {
                focus_main_window(app);
                let _ = app.emit(
                    "desktop:switch-server",
                    serde_json::json!({ "server_id": "cloud-default" }),
                );
            }
            "switch_local" => {
                focus_main_window(app);
                let _ = app.emit(
                    "desktop:switch-server",
                    serde_json::json!({ "server_id": "local-default" }),
                );
            }
            "approvals" => {
                focus_main_window(app);
                let _ = app.emit(
                    "desktop:navigate",
                    serde_json::json!({ "path": "/system/intercept/approvals" }),
                );
            }
            "identities" => {
                focus_main_window(app);
                let _ = app.emit(
                    "desktop:navigate",
                    serde_json::json!({ "path": "/function/identities" }),
                );
            }
            "quit" => {
                local_engine.shutdown_sync();
                app.exit(0);
            }
            _ => {}
        });

    if let Some(icon) = app.default_window_icon().cloned() {
        builder = builder.icon(icon);
    }

    let _tray = builder.build(app)?;
    Ok(())
}

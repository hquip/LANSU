use crate::tray::update_tray_tooltip;
use serde::Deserialize;
use std::collections::HashSet;
use std::sync::Mutex;
use std::time::Duration;
use tauri::{AppHandle, Emitter};
use tauri_plugin_notification::NotificationExt;

#[derive(Debug, Clone, Default)]
pub struct ActiveSession {
    pub base_url: String,
    pub token: String,
    pub server_name: String,
}

#[derive(Default)]
pub struct MonitorState {
    session: Mutex<ActiveSession>,
}

impl MonitorState {
    pub fn update(&self, base_url: String, token: String, server_name: String) {
        if let Ok(mut guard) = self.session.lock() {
            guard.base_url = base_url.trim().trim_end_matches('/').to_string();
            guard.token = token.trim().to_string();
            guard.server_name = server_name.trim().to_string();
        }
    }

    pub fn snapshot(&self) -> ActiveSession {
        self.session
            .lock()
            .map(|g| g.clone())
            .unwrap_or_default()
    }
}

#[derive(Deserialize)]
struct FindingsResp {
    #[serde(default)]
    findings: Vec<FindingLite>,
}

#[derive(Deserialize)]
struct FindingLite {
    id: i64,
    #[serde(default)]
    severity: String,
    #[serde(default)]
    name: String,
    #[serde(default)]
    summary: String,
}

#[derive(Deserialize)]
struct InterceptPendingResp {
    #[serde(default)]
    pending: Vec<InterceptItem>,
}

#[derive(Deserialize)]
struct InterceptItem {
    id: String,
    #[serde(default)]
    tool: String,
    #[serde(default)]
    summary: String,
}

#[derive(Deserialize)]
struct AuthRequestsResp {
    #[serde(default)]
    requests: Vec<AuthReqItem>,
}

#[derive(Deserialize)]
struct AuthReqItem {
    id: i64,
    #[serde(default)]
    task_id: String,
    #[serde(default)]
    profile_id: String,
    #[serde(default)]
    label: String,
    #[serde(default)]
    origin: String,
    #[serde(default)]
    state: String,
}

fn notify_os(app: &AppHandle, title: &str, body: &str) {
    let _ = app
        .notification()
        .builder()
        .title(title)
        .body(body)
        .show();
}

pub fn spawn_background_monitor(app: AppHandle, state: std::sync::Arc<MonitorState>) {
    tauri::async_runtime::spawn(async move {
        let cloud_client = match reqwest::Client::builder()
            .timeout(Duration::from_secs(8))
            .build()
        {
            Ok(c) => c,
            Err(_) => return,
        };
        let local_client = match reqwest::Client::builder()
            .timeout(Duration::from_secs(8))
            .no_proxy()
            .build()
        {
            Ok(c) => c,
            Err(_) => return,
        };

        let mut last_origin = String::new();
        let mut seeded_findings = false;
        let mut seen_findings: HashSet<i64> = HashSet::new();
        let mut seen_approvals: HashSet<String> = HashSet::new();
        let mut seen_auth_reqs: HashSet<i64> = HashSet::new();

        loop {
            tokio::time::sleep(Duration::from_secs(12)).await;

            let sess = state.snapshot();
            if sess.base_url.is_empty() || sess.token.is_empty() {
                continue;
            }
            let is_local = sess.base_url.contains("127.0.0.1") || sess.base_url.contains("localhost");
            let client = if is_local { &local_client } else { &cloud_client };
            if sess.base_url != last_origin {
                last_origin = sess.base_url.clone();
                seeded_findings = false;
                seen_findings.clear();
                seen_approvals.clear();
                seen_auth_reqs.clear();
            }

            let auth_header = format!("Bearer {}", sess.token);
            let mut pending_approvals = 0usize;
            let mut pending_auths = 0usize;

            // 1. Poll recent findings (seed existing IDs on first cycle so we only alert on NEW findings).
            let findings_url = format!("{}/api/exploration/findings?limit=15&offset=0", sess.base_url);
            if let Ok(resp) = client
                .get(&findings_url)
                .header("Authorization", &auth_header)
                .send()
                .await
            {
                if resp.status().is_success() {
                    if let Ok(data) = resp.json::<FindingsResp>().await {
                        if !seeded_findings {
                            for f in data.findings {
                                seen_findings.insert(f.id);
                            }
                            seeded_findings = true;
                        } else {
                            for f in data.findings {
                                if seen_findings.insert(f.id) {
                                    let sev = if f.severity.is_empty() { "info" } else { f.severity.as_str() };
                                    let title_text = if !f.name.is_empty() { &f.name } else { &f.summary };
                                    let notify_title = format!("LANSU 命中新漏洞 [{sev}]");
                                    notify_os(&app, &notify_title, title_text);
                                    let _ = app.emit(
                                        "desktop:alert",
                                        serde_json::json!({
                                            "kind": "finding",
                                            "title": notify_title,
                                            "body": title_text,
                                            "path": format!("/function/findings/detail?id={}", f.id)
                                        }),
                                    );
                                }
                            }
                        }
                    }
                }
            }

            // 2. Poll pending intercept approvals.
            let intercept_url = format!("{}/api/intercept/pending", sess.base_url);
            if let Ok(resp) = client
                .get(&intercept_url)
                .header("Authorization", &auth_header)
                .send()
                .await
            {
                if resp.status().is_success() {
                    if let Ok(data) = resp.json::<InterceptPendingResp>().await {
                        pending_approvals = data.pending.len();
                        for item in data.pending {
                            if seen_approvals.insert(item.id.clone()) {
                                let body = format!("工具 {}：{}", item.tool, item.summary);
                                notify_os(&app, "LANSU 等待人工审批拦截", &body);
                                let _ = app.emit(
                                    "desktop:alert",
                                    serde_json::json!({
                                        "kind": "approval",
                                        "title": "等待人工审批拦截",
                                        "body": body,
                                        "path": "/system/intercept/approvals"
                                    }),
                                );
                            }
                        }
                    }
                }
            }

            // 3. Poll pending human authentication / Cookie requests.
            let auth_url = format!("{}/api/auth/requests", sess.base_url);
            if let Ok(resp) = client
                .get(&auth_url)
                .header("Authorization", &auth_header)
                .send()
                .await
            {
                if resp.status().is_success() {
                    if let Ok(data) = resp.json::<AuthRequestsResp>().await {
                        let active_reqs: Vec<AuthReqItem> = data
                            .requests
                            .into_iter()
                            .filter(|r| r.state == "pending")
                            .collect();
                        pending_auths = active_reqs.len();
                        for req in active_reqs {
                            if seen_auth_reqs.insert(req.id) {
                                let body = format!(
                                    "任务 #{} · {} ({}) — 可在桌面端内置登录窗一键同步",
                                    req.task_id, req.label, req.origin
                                );
                                notify_os(&app, "LANSU 需要提供登录态 / Cookie", &body);
                                let _ = app.emit(
                                    "desktop:alert",
                                    serde_json::json!({
                                        "kind": "auth_request",
                                        "title": "需要提供登录态 / Cookie",
                                        "body": body,
                                        "cookieSync": {
                                            "taskId": req.task_id,
                                            "profileId": req.profile_id,
                                            "origin": req.origin,
                                            "loginUrl": req.origin,
                                        }
                                    }),
                                );
                            }
                        }
                    }
                }
            }

            let label = if sess.server_name.is_empty() {
                sess.base_url.as_str()
            } else {
                sess.server_name.as_str()
            };
            let tip = if pending_approvals > 0 || pending_auths > 0 {
                format!("LANSU · {label} | 待审批 {pending_approvals} · 待登录 {pending_auths}")
            } else {
                format!("LANSU · {label} | 在线监控中")
            };
            update_tray_tooltip(&app, &tip);
        }
    });
}

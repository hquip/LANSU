use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, HashSet};
use tauri::{AppHandle, Manager, WebviewUrl, WebviewWindowBuilder};
use url::Url;

pub const AUTH_WINDOW_LABEL: &str = "lansu-auth-login";

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ExtractedIdentityCookie {
    pub name: String,
    pub value: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub domain: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub path: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub expires: Option<f64>,
    #[serde(rename = "httpOnly", skip_serializing_if = "Option::is_none")]
    pub http_only: Option<bool>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub secure: Option<bool>,
    #[serde(rename = "sameSite", skip_serializing_if = "Option::is_none")]
    pub same_site: Option<String>,
}

#[derive(Debug, Clone, Serialize)]
pub struct ExtractedCookiesReport {
    pub origin: String,
    pub total_captured: usize,
    pub matched_count: usize,
    pub http_only_count: usize,
    pub key_cookie_names: Vec<String>,
    pub cookies: Vec<ExtractedIdentityCookie>,
    pub cookie_header: String,
}

#[derive(Debug, Clone, Serialize)]
pub struct OpenAuthWindowResult {
    pub opened: bool,
    pub url: String,
}

fn validate_http_url(raw: &str) -> Result<Url, String> {
    let parsed = Url::parse(raw.trim()).map_err(|_| "目标登录 URL 格式无效".to_string())?;
    match parsed.scheme() {
        "http" | "https" if parsed.host_str().is_some() => Ok(parsed),
        _ => Err("仅支持 http:// 或 https:// 登录网址".to_string()),
    }
}

pub fn open_auth_window(
    app: &AppHandle,
    raw_url: &str,
    title: &str,
) -> Result<OpenAuthWindowResult, String> {
    let parsed = validate_http_url(raw_url)?;
    if let Some(existing) = app.get_webview_window(AUTH_WINDOW_LABEL) {
        let _ = existing.navigate(parsed.clone());
        let _ = existing.unminimize();
        let _ = existing.show();
        let _ = existing.set_focus();
        return Ok(OpenAuthWindowResult {
            opened: true,
            url: parsed.to_string(),
        });
    }

    let mut builder = WebviewWindowBuilder::new(
        app,
        AUTH_WINDOW_LABEL,
        WebviewUrl::External(parsed.clone()),
    )
    .title(if title.trim().is_empty() {
        "LANSU 内置登录窗"
    } else {
        title.trim()
    })
    .inner_size(1120.0, 780.0)
    .min_inner_size(720.0, 520.0)
    .center()
    .resizable(true);

    // Keep the login browser profile isolated from the main LANSU console webview
    // while persisting sessions across reloads so 2FA/Passkey logins stay fast.
    if let Ok(base_dir) = app.path().app_data_dir() {
        let profile_dir = base_dir.join("auth-browser-profile");
        let _ = std::fs::create_dir_all(&profile_dir);
        builder = builder.data_directory(profile_dir);
    }

    let win = builder
        .build()
        .map_err(|e| format!("创建内置登录窗口失败: {e}"))?;
    let _ = win.show();
    let _ = win.set_focus();

    Ok(OpenAuthWindowResult {
        opened: true,
        url: parsed.to_string(),
    })
}

pub fn close_auth_window(app: &AppHandle) -> Result<(), String> {
    if let Some(win) = app.get_webview_window(AUTH_WINDOW_LABEL) {
        win.close().map_err(|e| format!("关闭登录窗失败: {e}"))?;
    }
    Ok(())
}

pub fn get_auth_window_url(app: &AppHandle) -> Result<String, String> {
    let win = app
        .get_webview_window(AUTH_WINDOW_LABEL)
        .ok_or_else(|| "内置登录窗尚未打开".to_string())?;
    win.url()
        .map(|u| u.to_string())
        .map_err(|e| format!("读取当前 URL 失败: {e}"))
}

fn cookie_domain_matches_host(cookie_domain: &str, target_host: &str) -> bool {
    let d = cookie_domain.trim().trim_start_matches('.').to_ascii_lowercase();
    let h = target_host.trim().to_ascii_lowercase();
    if d.is_empty() {
        return true;
    }
    h == d || h.ends_with(&format!(".{d}"))
}

fn is_high_priority_auth_cookie(name: &str) -> bool {
    let upper = name.to_ascii_uppercase();
    matches!(
        upper.as_str(),
        "SID"
            | "HSID"
            | "SSID"
            | "APISID"
            | "SAPISID"
            | "OSID"
            | "SIDCC"
            | "NID"
            | "__SECURE-1PSID"
            | "__SECURE-3PSID"
            | "__SECURE-1PSIDTS"
            | "__SECURE-3PSIDTS"
            | "__SECURE-1PSIDCC"
            | "__SECURE-3PSIDCC"
            | "__SECURE-1PAPISID"
            | "__SECURE-3PAPISID"
            | "__SECURE-OSID"
            | "KA_SESSIONID"
            | "USER_SESSION"
            | "JSESSIONID"
            | "PHPSESSID"
            | "CONNECT.SID"
    ) || upper.contains("SESSION")
        || upper.contains("TOKEN")
        || upper.contains("AUTH")
        || upper.contains("CSRF")
        || upper.contains("XSRF")
        || upper.contains("JWT")
        || upper.contains("PSID")
}

fn valid_cookie_name_and_val(name: &str, value: &str) -> bool {
    if name.is_empty() || value.contains('\r') || value.contains('\n') || value.contains(';') {
        return false;
    }
    name.bytes().all(|b| {
        b.is_ascii_alphanumeric()
            || matches!(
                b,
                b'!' | b'#' | b'$' | b'%' | b'&' | b'\'' | b'*' | b'+' | b'-' | b'.' | b'^' | b'_' | b'`' | b'|' | b'~'
            )
    })
}

/// Extracts cookies directly from the live WebView2 CookieManager inside the
/// built-in login window — capturing ALL HttpOnly & Secure cookies that JS
/// document.cookie cannot read — and filters them to match LANSU identity's
/// strict origin validation (`identity/store.go:validateCredentials`).
pub fn extract_login_cookies(
    app: &AppHandle,
    target_origin: &str,
    extra_urls: Vec<String>,
) -> Result<ExtractedCookiesReport, String> {
    let win = app
        .get_webview_window(AUTH_WINDOW_LABEL)
        .ok_or_else(|| "请先点击「打开内置登录窗」并完成登录后再提取 Cookie".to_string())?;

    let origin_url = validate_http_url(target_origin)?;
    let target_host = origin_url
        .host_str()
        .ok_or_else(|| "目标源缺少主机名".to_string())?
        .to_ascii_lowercase();
    let normalized_origin = format!(
        "{}://{}{}",
        origin_url.scheme(),
        target_host,
        origin_url.port().map(|p| format!(":{p}")).unwrap_or_default()
    );

    // Query both cookies_for_url(target_origin + extra_urls) and full cookies() jar
    // so parent-domain cookies (like .google.com SID/__Secure-1PSID/SAPISID) and
    // host-only cookies (like console.cloud.google.com OSID) are both captured.
    let mut raw_cookies = Vec::new();
    let mut probe_urls = vec![origin_url.clone()];
    if let Ok(live) = win.url() {
        if live.scheme() == "http" || live.scheme() == "https" {
            probe_urls.push(live);
        }
    }
    for u_raw in extra_urls {
        if let Ok(u) = validate_http_url(&u_raw) {
            probe_urls.push(u);
        }
    }

    let mut seen_urls = HashSet::new();
    for u in probe_urls {
        if !seen_urls.insert(u.to_string()) {
            continue;
        }
        if let Ok(list) = win.cookies_for_url(u) {
            raw_cookies.extend(list);
        }
    }
    if let Ok(all) = win.cookies() {
        raw_cookies.extend(all);
    }

    let total_captured = raw_cookies.len();

    // Deduplicate by (name, domain, path) keeping the most specific / newest match.
    let mut dedup: BTreeMap<(String, String, String), ExtractedIdentityCookie> = BTreeMap::new();
    for c in raw_cookies {
        let name = c.name().trim().to_string();
        let value = c.value().trim().to_string();
        if !valid_cookie_name_and_val(&name, &value) {
            continue;
        }
        let domain_str = c.domain().unwrap_or("").trim().to_string();
        if !cookie_domain_matches_host(&domain_str, &target_host) {
            continue;
        }
        let path_str = c.path().unwrap_or("/").trim().to_string();
        let path_norm = if path_str.is_empty() {
            "/".to_string()
        } else {
            path_str
        };

        let expires = c.expires_datetime().map(|dt| dt.unix_timestamp() as f64);
        let same_site = c.same_site().map(|s| format!("{s:?}"));
        let item = ExtractedIdentityCookie {
            name: name.clone(),
            value,
            domain: if domain_str.is_empty() {
                None
            } else {
                Some(domain_str.clone())
            },
            path: Some(path_norm.clone()),
            expires,
            http_only: c.http_only(),
            secure: c.secure(),
            same_site,
        };
        dedup.insert((name, domain_str, path_norm), item);
    }

    // Prioritize high-value auth cookies and enforce LANSU's 100-cookie cap.
    let mut matched: Vec<ExtractedIdentityCookie> = dedup.into_values().collect();
    matched.sort_by(|a, b| {
        let pa = if is_high_priority_auth_cookie(&a.name) { 0 } else { 1 };
        let pb = if is_high_priority_auth_cookie(&b.name) { 0 } else { 1 };
        let ha = if a.http_only.unwrap_or(false) { 0 } else { 1 };
        let hb = if b.http_only.unwrap_or(false) { 0 } else { 1 };
        (pa, ha, a.name.as_str()).cmp(&(pb, hb, b.name.as_str()))
    });
    if matched.len() > 100 {
        matched.truncate(100);
    }

    let http_only_count = matched.iter().filter(|c| c.http_only.unwrap_or(false)).count();
    let key_cookie_names: Vec<String> = matched
        .iter()
        .filter(|c| is_high_priority_auth_cookie(&c.name))
        .map(|c| c.name.clone())
        .collect::<Vec<_>>();

    // Deduplicate cookie header by name (preferring host-specific match if duplicate names exist).
    let mut header_seen = HashSet::new();
    let mut header_pairs = Vec::new();
    for c in &matched {
        if header_seen.insert(c.name.clone()) {
            header_pairs.push(format!("{}={}", c.name, c.value));
        }
    }

    Ok(ExtractedCookiesReport {
        origin: normalized_origin,
        total_captured,
        matched_count: matched.len(),
        http_only_count,
        key_cookie_names,
        cookies: matched,
        cookie_header: header_pairs.join("; "),
    })
}

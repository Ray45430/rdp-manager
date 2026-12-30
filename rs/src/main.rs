//! RDP 连接管理器（Rust 便携版）
//! - 界面只管地址与凭证；真正的连接交给系统 mstsc.exe 发起，窗口行为与原生一致
//! - 密码用 Windows DPAPI（当前用户）加密后存本地 connections.json，不落明文
//! - 配置与 exe 同目录（便携）；可用环境变量 RDP_MANAGER_DIR 覆盖数据目录
#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]

mod win;

use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::mpsc;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD as B64;
use eframe::egui;
use serde::{Deserialize, Serialize};
use windows_sys::Win32::Foundation::SYSTEMTIME;
use windows_sys::Win32::System::SystemInformation::GetLocalTime;

const PAGE_TITLE: &str = "RDP 连接管理器";
const PRESETS: [(i64, i64); 6] = [
    (1920, 1080),
    (1600, 900),
    (1366, 768),
    (1280, 720),
    (2560, 1440),
    (3840, 2160),
];

fn d_port() -> i64 { 3389 }
fn d_w() -> i64 { 1920 }
fn d_h() -> i64 { 1080 }
fn d_win_w() -> i64 { 1180 }
fn d_win_h() -> i64 { 760 }

// ---------------- 数据模型 ----------------

#[derive(Serialize, Deserialize, Clone)]
struct Conn {
    #[serde(default)]
    id: String,
    #[serde(default)]
    name: String,
    #[serde(default)]
    host: String,
    #[serde(default = "d_port")]
    port: i64,
    #[serde(default)]
    user: String,
    #[serde(default = "d_w")]
    width: i64,
    #[serde(default = "d_h")]
    height: i64,
    #[serde(default)]
    fullscreen: bool,
    #[serde(default)]
    note: String,
    #[serde(default)]
    password_blob: String,
    /// 明确标记该账号为空密码（无密码）；空密码 mstsc 仍会弹凭据框，但用户名按此预填
    #[serde(default)]
    no_password: bool,
    #[serde(default)]
    updated_at: String,
    /// 运行期标记：密码密文能否用当前用户/机器解开（不落盘）
    #[serde(skip)]
    pwd_ok: bool,
}

impl Default for Conn {
    fn default() -> Self {
        Self {
            id: String::new(),
            name: String::new(),
            host: String::new(),
            port: 3389,
            user: String::new(),
            width: 1920,
            height: 1080,
            fullscreen: false,
            note: String::new(),
            password_blob: String::new(),
            no_password: false,
            updated_at: String::new(),
            pwd_ok: true,
        }
    }
}

#[derive(Serialize, Deserialize, Clone)]
struct Settings {
    #[serde(default = "d_win_w")]
    window_w: i64,
    #[serde(default = "d_win_h")]
    window_h: i64,
    /// 首次引导（创建快捷方式/关闭警告）是否已完成
    #[serde(default)]
    first_run_done: bool,
}

impl Default for Settings {
    fn default() -> Self {
        Self {
            window_w: 1180,
            window_h: 760,
            first_run_done: false,
        }
    }
}

#[derive(Deserialize)]
struct ConnFile {
    #[serde(default)]
    connections: Vec<Conn>,
}

#[derive(Serialize)]
struct ConnFileOut<'a> {
    connections: &'a [Conn],
}

fn data_dir() -> PathBuf {
    if let Ok(d) = std::env::var("RDP_MANAGER_DIR") {
        if !d.trim().is_empty() {
            return PathBuf::from(d);
        }
    }
    std::env::current_exe()
        .ok()
        .and_then(|p| p.parent().map(|x| x.to_path_buf()))
        .unwrap_or_else(|| PathBuf::from("."))
}

fn load_connections(path: &Path) -> Result<Vec<Conn>, String> {
    let text = match std::fs::read_to_string(path) {
        Ok(t) => t,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(Vec::new()),
        Err(e) => return Err(format!("读取 connections.json 失败: {}", e)),
    };
    serde_json::from_str::<ConnFile>(&text)
        .map(|f| f.connections)
        .map_err(|e| format!("解析 connections.json 失败: {}", e))
}

fn save_connections(path: &Path, conns: &[Conn]) -> std::io::Result<()> {
    let text = serde_json::to_string_pretty(&ConnFileOut { connections: conns })
        .map_err(|e| std::io::Error::other(e.to_string()))?;
    let tmp = path.with_extension("json.tmp");
    std::fs::write(&tmp, text.as_bytes())?;
    std::fs::rename(&tmp, path)
}

fn load_settings(path: &Path) -> Settings {
    std::fs::read_to_string(path)
        .ok()
        .and_then(|t| serde_json::from_str::<Settings>(&t).ok())
        .unwrap_or_default()
}

fn save_settings(path: &Path, s: &Settings) {
    if let Ok(text) = serde_json::to_string_pretty(s) {
        let tmp = path.with_extension("json.tmp");
        if std::fs::write(&tmp, text.as_bytes()).is_ok() {
            let _ = std::fs::rename(&tmp, path);
        }
    }
}

fn clean_int(s: &str, default: i64) -> i64 {
    s.trim().parse::<i64>().ok().filter(|n| *n > 0).unwrap_or(default)
}

fn clean_port(s: &str, default: i64) -> i64 {
    s.trim()
        .parse::<i64>()
        .ok()
        .filter(|n| (1..=65535).contains(n))
        .unwrap_or(default)
}

fn sanitize_rdp_field(s: &str) -> String {
    s.trim()
        .chars()
        .filter(|c| *c != '\r' && *c != '\n' && *c != '\0')
        .collect()
}

/// 拆分主机与端口：
/// - 支持 `10.0.0.1:13389`、`host.local:3390`、`[fe80::1]:13389` 自动拆出端口；
/// - 裸 IPv6（如 `fe80::1`）不误拆；
/// - 未带端口时使用端口输入框的值，为空或非法时默认 `3389`。
fn split_host_port(raw_host: &str, raw_port: &str) -> (String, i64) {
    let h = sanitize_rdp_field(raw_host);
    let fallback_port = clean_port(raw_port, 3389);
    if h.is_empty() {
        return (h, fallback_port);
    }
    // [IPv6]:port 或 [IPv6]
    if let Some(rest) = h.strip_prefix('[') {
        if let Some(end) = rest.find(']') {
            let addr = rest[..end].trim();
            let after = rest[end + 1..].trim();
            if let Some(p_str) = after.strip_prefix(':') {
                if let Ok(p) = p_str.trim().parse::<i64>() {
                    if (1..=65535).contains(&p) {
                        return (addr.to_string(), p);
                    }
                }
            }
            if after.is_empty() && !addr.is_empty() {
                return (addr.to_string(), fallback_port);
            }
        }
        return (h, fallback_port);
    }
    // 单冒号 host:port（不含裸 IPv6 的多冒号）
    if h.matches(':').count() == 1 {
        if let Some((addr, p_str)) = h.split_once(':') {
            let addr = addr.trim();
            if !addr.is_empty() {
                if let Ok(p) = p_str.trim().parse::<i64>() {
                    if (1..=65535).contains(&p) {
                        return (addr.to_string(), p);
                    }
                }
            }
        }
    }
    (h, fallback_port)
}

fn now_str() -> String {
    unsafe {
        let mut st: SYSTEMTIME = std::mem::zeroed();
        GetLocalTime(&mut st);
        format!(
            "{:04}-{:02}-{:02} {:02}:{:02}:{:02}",
            st.wYear, st.wMonth, st.wDay, st.wHour, st.wMinute, st.wSecond
        )
    }
}

fn gen_id(conns: &[Conn]) -> String {
    loop {
        let mut seed = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default()
            .as_nanos() as u64;
        seed ^= (std::process::id() as u64).wrapping_mul(0x9E37_79B9_7F4A_7C15);
        seed ^= seed << 13;
        seed ^= seed >> 7;
        seed ^= seed << 17;
        let id = format!("{:08x}", (seed & 0xffff_ffff) as u32);
        if !conns.iter().any(|c| c.id == id) {
            return id;
        }
    }
}

// ---------------- 密码（DPAPI） ----------------

fn encrypt_password(password: &str) -> Result<String, String> {
    let bytes: Vec<u8> = password.encode_utf16().flat_map(|u| u.to_le_bytes()).collect();
    let blob = win::dpapi_protect(&bytes)?;
    Ok(B64.encode(blob))
}

fn decrypt_password(blob_b64: &str) -> Result<String, String> {
    let raw = B64.decode(blob_b64.trim()).map_err(|e| e.to_string())?;
    let plain = win::dpapi_unprotect(&raw)?;
    let units: Vec<u16> = plain
        .chunks_exact(2)
        .map(|c| u16::from_le_bytes([c[0], c[1]]))
        .collect();
    Ok(String::from_utf16_lossy(&units))
}

// ---------------- mstsc ----------------

fn format_rdp_addr(host: &str, port: i64) -> String {
    let host = sanitize_rdp_field(host);
    let port = if (1..=65535).contains(&port) {
        port
    } else {
        3389
    };
    if port == 3389 {
        host
    } else if host.contains(':') && !host.starts_with('[') {
        format!("[{}]:{}", host, port)
    } else {
        format!("{}:{}", host, port)
    }
}

fn build_rdp_text(c: &Conn, cred_mode: bool, password_valid: bool) -> String {
    let user = sanitize_rdp_field(&c.user);
    let addr = format_rdp_addr(&c.host, c.port);
    let mut lines: Vec<String> = Vec::new();
    lines.push(format!("full address:s:{}", addr));
    if cred_mode {
        // 用户名和密码都由凭据管理器（TERMSRV/<host>）提供，.rdp 不写 username
        lines.push("prompt for credentials:i:0".into());
    } else if password_valid {
        // 内嵌凭据回退：username + password 必须成对出现，否则 NLA 失败会回退成当前登录用户 SSO
        lines.push("prompt for credentials:i:0".into());
        if !user.is_empty() {
            lines.push(format!("username:s:{}", user));
        }
        if !c.password_blob.is_empty() {
            if let Ok(raw) = B64.decode(c.password_blob.trim()) {
                let hex: String = raw.iter().map(|b| format!("{:02X}", b)).collect();
                lines.push(format!("password 51:b:{}", hex));
            }
        }
    } else {
        // 密码密文解不开或未存密码：让 mstsc 弹凭据框，不写 username 以免走 SSO
        lines.push("prompt for credentials:i:1".into());
    }
    if c.fullscreen {
        lines.push("screen mode id:i:2".into());
    } else {
        let rw = if c.width > 0 { c.width } else { 1920 };
        let rh = if c.height > 0 { c.height } else { 1080 };
        let (l, t, r, b) = win::centered_rdp_winpos(rw, rh);
        lines.push("screen mode id:i:1".into());
        lines.push(format!("desktopwidth:i:{}", rw));
        lines.push(format!("desktopheight:i:{}", rh));
        lines.push(format!("winposstr:s:0,1,{},{},{},{}", l, t, r, b));
        lines.push("smart sizing:i:0".into());
        lines.push("dynamic resolution:i:0".into());
    }
    lines.push("session bpp:i:32".into());
    lines.push("autoreconnection enabled:i:1".into());
    lines.push("prompt for credentials once:i:0".into());
    lines.push("authentication level:i:0".into());
    lines.join("\r\n") + "\r\n"
}

fn write_rdp_file(path: &Path, text: &str) -> std::io::Result<()> {
    if text.is_ascii() {
        std::fs::write(path, text.as_bytes())
    } else {
        // 含非 ASCII（如中文用户名）：按 Python 版同样写 UTF-16 LE with BOM
        let mut data: Vec<u8> = vec![0xFF, 0xFE];
        for u in text.encode_utf16() {
            data.extend_from_slice(&u.to_le_bytes());
        }
        std::fs::write(path, data)
    }
}

fn write_credential(c: &Conn) -> bool {
    let host = sanitize_rdp_field(&c.host);
    let user = sanitize_rdp_field(&c.user);
    if host.is_empty() || c.password_blob.is_empty() {
        return false;
    }
    let Ok(pwd) = decrypt_password(&c.password_blob) else {
        return false;
    };
    win::write_termsrv_credential(&host, &user, &pwd)
}

fn log_line(tmp_dir: &Path, msg: &str) {
    let _ = std::fs::create_dir_all(tmp_dir);
    let path = tmp_dir.join("launch.log");
    // 超过 512 KB 时轮转一份 .old，避免无限增长
    if let Ok(meta) = std::fs::metadata(&path) {
        if meta.len() > 512 * 1024 {
            let old = tmp_dir.join("launch.log.old");
            let _ = std::fs::rename(&path, old);
        }
    }
    let line = format!("{} {}\n", now_str(), msg);
    if let Ok(mut f) = std::fs::OpenOptions::new().create(true).append(true).open(path) {
        use std::io::Write as _;
        let _ = f.write_all(line.as_bytes());
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum LaunchMode {
    EmptyPasswordPrompt,
    CredMan,
    RdpPassword,
    Prompt,
}

impl LaunchMode {
    fn log_tag(self) -> &'static str {
        match self {
            Self::EmptyPasswordPrompt => "empty-password-prompt",
            Self::CredMan => "credman",
            Self::RdpPassword => "rdp-password",
            Self::Prompt => "prompt",
        }
    }

    fn status_label(self) -> &'static str {
        match self {
            Self::EmptyPasswordPrompt => "空密码：凭据框已预填用户名，直接点确定",
            Self::CredMan => "凭据管理器",
            Self::RdpPassword => "rdp 内嵌密码",
            Self::Prompt => "未保存密码，mstsc 会弹框",
        }
    }
}

/// 返回 (mstsc pid, 实际凭据模式)
fn launch_mstsc(c: &Conn, tmp_dir: &Path) -> Result<(u32, LaunchMode), String> {
    launch_mstsc_inner(c, None, tmp_dir)
}

/// 临时连接（仅连一次，不落盘 connections.json；明文密码仅在内存中直接写入会话凭据管理器）
fn launch_mstsc_quick(c: &Conn, plain_pwd: &str, tmp_dir: &Path) -> Result<(u32, LaunchMode), String> {
    let opt = if c.no_password || plain_pwd.is_empty() {
        None
    } else {
        Some(plain_pwd)
    };
    launch_mstsc_inner(c, opt, tmp_dir)
}

static QUICK_SEQ: AtomicU64 = AtomicU64::new(1);

fn cleanup_old_quick_rdps(tmp_dir: &Path, max_age: Duration) {
    let Ok(entries) = std::fs::read_dir(tmp_dir) else {
        return;
    };
    let now = SystemTime::now();
    for entry in entries.flatten() {
        let path = entry.path();
        let Some(name) = path.file_name().and_then(|n| n.to_str()) else {
            continue;
        };
        if !name.starts_with("_quick") || !name.ends_with(".rdp") {
            continue;
        }
        let stale = entry
            .metadata()
            .ok()
            .and_then(|m| m.modified().ok())
            .and_then(|t| now.duration_since(t).ok())
            .map(|age| age >= max_age)
            .unwrap_or(false);
        if stale {
            let _ = std::fs::remove_file(path);
        }
    }
}

fn next_quick_rdp_path(tmp_dir: &Path) -> PathBuf {
    let ms = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_millis();
    let seq = QUICK_SEQ.fetch_add(1, Ordering::Relaxed);
    tmp_dir.join(format!("_quick_{}_{}.rdp", ms, seq))
}

fn launch_mstsc_inner(
    c: &Conn,
    plain_pwd: Option<&str>,
    tmp_dir: &Path,
) -> Result<(u32, LaunchMode), String> {
    let _ = std::fs::create_dir_all(tmp_dir);
    let rdp_path = if c.id == "_quick" {
        cleanup_old_quick_rdps(tmp_dir, Duration::from_secs(60));
        next_quick_rdp_path(tmp_dir)
    } else {
        tmp_dir.join(format!("{}.rdp", if c.id.is_empty() { "conn" } else { &c.id }))
    };
    let host = sanitize_rdp_field(&c.host);
    let user = sanitize_rdp_field(&c.user);
    let addr = format_rdp_addr(&c.host, c.port);
    // 自动将该主机写入当前用户 LocalDevices（0xFFFF），跳过“无法识别发布者”重复弹窗（无需管理员权限）
    win::trust_local_device(&addr, &host);
    let empty_pwd = c.no_password;
    let mut rdp_conn = c.clone();
    let (cred_ok, pwd_valid) = if empty_pwd {
        // 空密码：mstsc 强制弹凭据框（Windows 客户端对空密码要求交互确认）。
        // ① 删掉旧 TERMSRV 条目，避免 mstsc 拿旧账号密码误登；
        // ② 把 UsernameHint 写成该连接的用户名，让凭据框预填正确账号。
        if !host.is_empty() {
            win::delete_termsrv_credential(&host);
            win::set_username_hint(&host, &user);
        }
        (false, false)
    } else if let Some(pwd) = plain_pwd {
        let cred_ok = if !host.is_empty() {
            win::write_termsrv_credential(&host, &user, pwd)
        } else {
            false
        };
        if cred_ok {
            (true, true)
        } else if let Ok(blob) = encrypt_password(pwd) {
            rdp_conn.password_blob = blob;
            (false, true)
        } else {
            (false, false)
        }
    } else {
        let valid = !c.password_blob.is_empty() && decrypt_password(&c.password_blob).is_ok();
        if valid {
            (write_credential(c), true)
        } else {
            // 未保存密码或密文解不开：清掉同主机残留的旧凭据，避免 mstsc 用旧凭据误登
            if !host.is_empty() {
                win::delete_termsrv_credential(&host);
            }
            (false, false)
        }
    };
    let mode = if empty_pwd {
        LaunchMode::EmptyPasswordPrompt
    } else if cred_ok {
        LaunchMode::CredMan
    } else if pwd_valid {
        LaunchMode::RdpPassword
    } else {
        LaunchMode::Prompt
    };
    log_line(
        tmp_dir,
        &format!(
            "launch host={} user={} cred_ok={} pwd_valid={} no_password={} quick={} mode={}",
            host,
            user,
            cred_ok,
            pwd_valid,
            empty_pwd,
            c.id == "_quick",
            mode.log_tag()
        ),
    );
    let text = build_rdp_text(&rdp_conn, cred_ok, pwd_valid);
    write_rdp_file(&rdp_path, &text).map_err(|e| format!("写 .rdp 失败: {}", e))?;
    let child = Command::new("mstsc.exe")
        .arg(&rdp_path)
        .spawn()
        .map_err(|e| format!("启动 mstsc 失败: {}", e))?;
    Ok((child.id(), mode))
}

// ---------------- 界面 ----------------

fn setup_fonts(ctx: &egui::Context) {
    let windir = std::env::var("WINDIR").unwrap_or_else(|_| "C:\\Windows".to_string());
    let font_dir = PathBuf::from(windir).join("Fonts");
    let candidates = [
        "msyh.ttc",
        "msyhbd.ttc",
        "simhei.ttf",
        "Deng.ttf",
        "simsun.ttc",
    ];
    for name in candidates {
        if let Ok(bytes) = std::fs::read(font_dir.join(name)) {
            let mut fd = egui::FontData::from_owned(bytes);
            fd.index = 0;
            let mut fonts = egui::FontDefinitions::default();
            fonts.font_data.insert("cjk".to_owned(), std::sync::Arc::new(fd));
            for fam in [egui::FontFamily::Proportional, egui::FontFamily::Monospace] {
                fonts.families.entry(fam).or_default().insert(0, "cjk".to_owned());
            }
            ctx.set_fonts(fonts);
            return;
        }
    }
}

struct EditState {
    id: String,
    name: String,
    host: String,
    port: String,
    user: String,
    password: String,
    width: String,
    height: String,
    fullscreen: bool,
    note: String,
    no_password: bool,
    had_password: bool,
    pwd_broken: bool,
    error: String,
}

enum Act {
    Connect(usize),
    Edit(usize),
    Copy(usize),
    Delete(usize),
}

struct FirstRun {
    create_shortcut: bool,
    disable_warning: bool,
}

struct WarningToggleDone {
    now_disabled: bool,
    msg: String,
    err: bool,
}

struct App {
    data_file: PathBuf,
    settings_file: PathBuf,
    tmp_dir: PathBuf,
    conns: Vec<Conn>,
    load_error: Option<String>,
    settings: Settings,
    search: String,
    edit: Option<EditState>,
    confirm_del: Option<String>,
    status: String,
    status_err: bool,
    last_size: (i64, i64),
    size_dirty_at: Option<Instant>,
    warning_disabled: bool,
    warning_rx: Option<mpsc::Receiver<WarningToggleDone>>,
    first_run: Option<FirstRun>,
}

impl App {
    fn new(cc: &eframe::CreationContext<'_>, dir: PathBuf) -> Self {
        setup_fonts(&cc.egui_ctx);
        let data_file = dir.join("connections.json");
        let settings_file = dir.join("settings.json");
        let tmp_dir = std::env::temp_dir().join("RdpManager");
        let (mut conns, load_error) = match load_connections(&data_file) {
            Ok(list) => (list, None),
            Err(e) => (Vec::new(), Some(e)),
        };
        for c in conns.iter_mut() {
            c.pwd_ok = c.password_blob.is_empty() || decrypt_password(&c.password_blob).is_ok();
        }
        let settings = load_settings(&settings_file);
        let warning_disabled = win::warning_disabled();
        let first_run = if settings.first_run_done {
            None
        } else {
            Some(FirstRun {
                create_shortcut: true,
                disable_warning: true,
            })
        };
        let (status, status_err) = match &load_error {
            Some(e) => (format!("{}（已保护原文件，保存前会自动备份）", e), true),
            None => (String::new(), false),
        };
        let mut app = Self {
            data_file,
            settings_file,
            tmp_dir,
            conns,
            load_error,
            settings,
            search: String::new(),
            edit: None,
            confirm_del: None,
            status,
            status_err,
            last_size: (0, 0),
            size_dirty_at: None,
            warning_disabled,
            warning_rx: None,
            first_run,
        };
        // 启动时若未保存任何连接且无引导窗/无配置损坏告警，自动弹出「新建连接」省一步点击
        if app.conns.is_empty() && app.load_error.is_none() && app.first_run.is_none() {
            app.open_new();
        }
        app
    }

    fn set_status(&mut self, msg: &str, err: bool) {
        self.status = msg.to_string();
        self.status_err = err;
    }

    fn save_data(&mut self) -> bool {
        if self.load_error.is_some() && self.data_file.exists() {
            let stamp = now_str().replace([':', ' ', '-'], "");
            let bak = self
                .data_file
                .with_extension(format!("json.broken.{}.bak", stamp));
            if let Err(e) = std::fs::copy(&self.data_file, &bak) {
                self.set_status(
                    &format!("原 connections.json 损坏且备份失败，已中止保存: {}", e),
                    true,
                );
                return false;
            }
            self.load_error = None;
        }
        if let Err(e) = save_connections(&self.data_file, &self.conns) {
            self.set_status(&format!("保存 connections.json 失败: {}", e), true);
            return false;
        }
        true
    }

    fn open_new(&mut self) {
        self.edit = Some(EditState {
            id: String::new(),
            name: String::new(),
            host: String::new(),
            port: "3389".into(),
            user: String::new(),
            password: String::new(),
            width: "1920".into(),
            height: "1080".into(),
            fullscreen: false,
            note: String::new(),
            no_password: false,
            had_password: false,
            pwd_broken: false,
            error: String::new(),
        });
    }

    fn open_edit(&mut self, idx: usize) {
        let Some(c) = self.conns.get(idx) else { return };
        self.edit = Some(EditState {
            id: c.id.clone(),
            name: c.name.clone(),
            host: c.host.clone(),
            port: c.port.to_string(),
            user: c.user.clone(),
            password: String::new(),
            width: c.width.to_string(),
            height: c.height.to_string(),
            fullscreen: c.fullscreen,
            note: c.note.clone(),
            no_password: c.no_password,
            had_password: !c.password_blob.is_empty(),
            pwd_broken: !c.pwd_ok,
            error: String::new(),
        });
    }

    fn save_edit(&mut self) {
        let extracted = {
            let Some(e) = self.edit.as_ref() else { return };
            let (host, port) = split_host_port(&e.host, &e.port);
            (
                e.id.clone(),
                e.name.trim().to_string(),
                host,
                port,
                sanitize_rdp_field(&e.user),
                clean_int(&e.width, 1920),
                clean_int(&e.height, 1080),
                e.fullscreen,
                e.note.trim().to_string(),
                e.password.clone(),
                e.no_password,
            )
        };
        let (id, name, host, port, user, width, height, fullscreen, note, pwd, no_password) =
            extracted;
        if name.is_empty() || host.is_empty() {
            if let Some(e) = self.edit.as_mut() {
                e.error = if host.is_empty() {
                    "主机不能为空".into()
                } else {
                    "保存需要填写名称（只想连一次请点「仅连接一次」）".into()
                };
            }
            return;
        }
        let new_id = if id.is_empty() { gen_id(&self.conns) } else { id };
        let now = now_str();
        if let Some(i) = self.conns.iter().position(|c| c.id == new_id) {
            let c = &mut self.conns[i];
            c.name = name;
            c.host = host;
            c.port = port;
            c.user = user;
            c.width = width;
            c.height = height;
            c.fullscreen = fullscreen;
            c.note = note;
            c.updated_at = now;
            c.no_password = no_password;
            if no_password {
                c.password_blob.clear();
                c.pwd_ok = true;
            } else if !pwd.is_empty() {
                match encrypt_password(&pwd) {
                    Ok(b) => {
                        c.password_blob = b;
                        c.pwd_ok = true;
                    }
                    Err(e) => {
                        self.set_status(&format!("密码加密失败: {}", e), true);
                        return;
                    }
                }
            }
        } else {
            let mut c = Conn {
                id: new_id,
                name,
                host,
                port,
                user,
                width,
                height,
                fullscreen,
                note,
                no_password,
                updated_at: now,
                ..Default::default()
            };
            if no_password {
                c.password_blob.clear();
                c.pwd_ok = true;
            } else if !pwd.is_empty() {
                match encrypt_password(&pwd) {
                    Ok(b) => c.password_blob = b,
                    Err(e) => {
                        self.set_status(&format!("密码加密失败: {}", e), true);
                        return;
                    }
                }
            }
            self.conns.push(c);
        }
        self.edit = None;
        if self.save_data() {
            self.set_status("已保存", false);
        }
    }

    fn connect_once_from_edit(&mut self) {
        let extracted = {
            let Some(e) = self.edit.as_ref() else { return };
            let (host, port) = split_host_port(&e.host, &e.port);
            (
                host,
                port,
                sanitize_rdp_field(&e.user),
                clean_int(&e.width, 1920),
                clean_int(&e.height, 1080),
                e.fullscreen,
                e.password.clone(),
                e.no_password,
            )
        };
        let (host, port, user, width, height, fullscreen, pwd, no_password) = extracted;
        if host.is_empty() {
            if let Some(e) = self.edit.as_mut() {
                e.error = "主机不能为空".into();
            }
            return;
        }
        let c = Conn {
            id: "_quick".into(),
            host: host.clone(),
            port,
            user: user.clone(),
            width,
            height,
            fullscreen,
            no_password,
            ..Default::default()
        };
        match launch_mstsc_quick(&c, &pwd, &self.tmp_dir) {
            Ok((pid, mode)) => {
                self.edit = None;
                let addr = format_rdp_addr(&host, port);
                self.set_status(
                    &format!(
                        "已启动临时连接 mstsc (pid {})  {}@{}  [{}]（未保存）",
                        pid,
                        user,
                        addr,
                        mode.status_label()
                    ),
                    false,
                );
                std::thread::spawn(move || {
                    win::foreground_when_ready(pid, Duration::from_secs(25));
                });
            }
            Err(err) => {
                if let Some(e) = self.edit.as_mut() {
                    e.error = err;
                }
            }
        }
    }

    fn copy_conn(&mut self, idx: usize) {
        let Some(src) = self.conns.get(idx).cloned() else { return };
        let mut c = src;
        c.id = gen_id(&self.conns);
        c.name = format!("{} 副本", c.name);
        c.updated_at = now_str();
        self.conns.push(c);
        if self.save_data() {
            self.set_status("已复制连接", false);
        }
    }

    fn delete_conn(&mut self, id: &str) {
        self.conns.retain(|c| c.id != id);
        if self.save_data() {
            self.set_status("已删除", false);
        }
    }

    fn connect(&mut self, idx: usize) {
        let Some(c) = self.conns.get(idx).cloned() else { return };
        match launch_mstsc(&c, &self.tmp_dir) {
            Ok((pid, mode)) => {
                self.set_status(
                    &format!(
                        "已启动 mstsc (pid {})  {}@{}  [{}]",
                        pid,
                        c.user,
                        c.host,
                        mode.status_label()
                    ),
                    false,
                );
                std::thread::spawn(move || {
                    win::foreground_when_ready(pid, Duration::from_secs(25));
                });
            }
            Err(e) => self.set_status(&e, true),
        }
    }

    /// 切换“未知连接警告”策略：在后台线程以管理员身份重跑自身 --set-warning，不阻塞 UI 主线程。
    fn toggle_warning(&mut self, ctx: &egui::Context) {
        if self.warning_rx.is_some() {
            return;
        }
        let enable_warning = self.warning_disabled; // 当前已关闭 → 点按钮是“开启警告”
        let arg = if enable_warning {
            "--set-warning 1"
        } else {
            "--set-warning 0"
        };
        let want_disabled = !enable_warning;
        let (tx, rx) = mpsc::channel();
        self.warning_rx = Some(rx);
        self.set_status("正在请求管理员授权…", false);
        let repaint_ctx = ctx.clone();
        std::thread::spawn(move || {
            let res = win::run_elevated_and_wait(arg);
            let now_disabled = win::warning_disabled();
            let done = match res {
                Err(msg) => WarningToggleDone {
                    now_disabled,
                    msg,
                    err: true,
                },
                Ok(true) if now_disabled == want_disabled => WarningToggleDone {
                    now_disabled,
                    msg: if now_disabled {
                        "已关闭未知连接警告（立即生效）".into()
                    } else {
                        "已开启未知连接警告（恢复默认）".into()
                    },
                    err: false,
                },
                _ => WarningToggleDone {
                    now_disabled,
                    msg: "策略写入失败或未生效".into(),
                    err: true,
                },
            };
            let _ = tx.send(done);
            repaint_ctx.request_repaint();
        });
    }

    fn poll_warning_toggle(&mut self) {
        let Some(rx) = self.warning_rx.as_ref() else {
            return;
        };
        match rx.try_recv() {
            Ok(done) => {
                self.warning_disabled = done.now_disabled;
                self.set_status(&done.msg, done.err);
                self.warning_rx = None;
            }
            Err(mpsc::TryRecvError::Disconnected) => {
                self.warning_disabled = win::warning_disabled();
                self.warning_rx = None;
            }
            Err(mpsc::TryRecvError::Empty) => {}
        }
    }

    fn track_window_size(&mut self, ctx: &egui::Context) {
        let rect = ctx.input(|i| i.viewport().inner_rect);
        let Some(r) = rect else { return };
        let w = r.width().round() as i64;
        let h = r.height().round() as i64;
        if w >= 500 && h >= 350 && (w != self.last_size.0 || h != self.last_size.1) {
            self.last_size = (w, h);
            self.size_dirty_at = Some(Instant::now());
            ctx.request_repaint_after(Duration::from_millis(800));
        }
        if let Some(t) = self.size_dirty_at {
            if t.elapsed() >= Duration::from_millis(700) {
                self.size_dirty_at = None;
                if (self.settings.window_w != w || self.settings.window_h != h)
                    && w >= 500
                    && h >= 350
                {
                    self.settings.window_w = w;
                    self.settings.window_h = h;
                    save_settings(&self.settings_file, &self.settings);
                }
            }
        }
    }
}

fn matches_kw(c: &Conn, kw: &str) -> bool {
    let hay = format!("{} {} {} {} {}", c.name, c.host, c.user, c.note, c.port).to_lowercase();
    kw.split_whitespace().all(|k| hay.contains(k))
}

impl eframe::App for App {
    fn ui(&mut self, ui: &mut egui::Ui, _frame: &mut eframe::Frame) {
        let ctx = ui.ctx().clone();
        self.poll_warning_toggle();
        self.track_window_size(&ctx);

        egui::Panel::top("top").show(ui, |ui| {
            ui.add_space(6.0);
            ui.horizontal(|ui| {
                ui.heading(PAGE_TITLE);
                ui.label(
                    egui::RichText::new(format!("v{}", env!("CARGO_PKG_VERSION")))
                        .weak()
                        .size(12.0),
                );
                ui.add_space(10.0);
                ui.add(
                    egui::TextEdit::singleline(&mut self.search)
                        .hint_text("搜索 名称 / 主机 / 用户 / 备注")
                        .desired_width(260.0),
                );
                if !self.search.is_empty() && ui.button("✕").clicked() {
                    self.search.clear();
                }
                ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                    if ui.button("＋ 新建连接").clicked() {
                        self.open_new();
                    }
                });
            });
            ui.add_space(6.0);
        });

        egui::Panel::bottom("status").show(ui, |ui| {
            ui.add_space(3.0);
            ui.horizontal(|ui| {
                let color = if self.status_err {
                    egui::Color32::from_rgb(220, 90, 70)
                } else {
                    ui.visuals().weak_text_color()
                };
                ui.label(
                    egui::RichText::new(if self.status.is_empty() { "就绪" } else { &self.status })
                        .color(color)
                        .size(12.0),
                );
                ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                    let busy = self.warning_rx.is_some();
                    let btn_text = if busy {
                        "切换中…"
                    } else if self.warning_disabled {
                        "开启警告"
                    } else {
                        "关闭警告"
                    };
                    if ui
                        .add_enabled(!busy, egui::Button::new(btn_text))
                        .on_hover_text("切换 Win11 .rdp 未知连接警告策略（写 HKLM RedirectionWarningDialogVersion=1，配合自动写入 LocalDevices 实现免弹窗，需要管理员确认）")
                        .clicked()
                    {
                        self.toggle_warning(&ctx);
                    }
                    if self.warning_disabled {
                        ui.label(
                            egui::RichText::new("未知连接警告：已关闭")
                                .color(egui::Color32::from_rgb(120, 180, 120))
                                .size(12.0),
                        );
                    } else {
                        ui.label(
                            egui::RichText::new("未知连接警告：开启")
                                .color(ui.visuals().weak_text_color())
                                .size(12.0),
                        );
                    }
                });
            });
            ui.add_space(3.0);
        });

        egui::CentralPanel::default().show(ui, |ui| {
            if let Some(err) = &self.load_error {
                ui.colored_label(
                    egui::Color32::from_rgb(220, 90, 70),
                    format!("⚠ {} — 已保护原文件；若继续新建保存，会自动先备份原文件。", err),
                );
                ui.add_space(6.0);
            }
            if self.conns.is_empty() {
                ui.centered_and_justified(|ui| {
                    ui.label(
                        egui::RichText::new("还没有连接，点右上角「＋ 新建连接」添加第一条（地址 + 账号 + 密码）")
                            .weak(),
                    );
                });
                return;
            }
            let kw = self.search.trim().to_lowercase();
            let items: Vec<usize> = self
                .conns
                .iter()
                .enumerate()
                .filter(|(_, c)| kw.is_empty() || matches_kw(c, &kw))
                .map(|(i, _)| i)
                .collect();
            if items.is_empty() {
                ui.centered_and_justified(|ui| {
                    ui.label(egui::RichText::new("没有匹配的连接，换个关键词试试").weak());
                });
                return;
            }
            egui::ScrollArea::vertical().auto_shrink([false; 2]).show(ui, |ui| {
                let mut action: Option<Act> = None;
                for &i in &items {
                    let c = &self.conns[i];
                    egui::Frame::group(ui.style()).show(ui, |ui| {
                        ui.horizontal(|ui| {
                            ui.vertical(|ui| {
                                let resp = ui.add(
                                    egui::Label::new(
                                        egui::RichText::new(&c.name).strong().size(15.0),
                                    )
                                    .sense(egui::Sense::click()),
                                );
                                if resp.double_clicked() {
                                    action = Some(Act::Connect(i));
                                }
                                let user = if c.user.is_empty() { "(无用户)" } else { &c.user };
                                let res = if c.fullscreen {
                                    "全屏".to_string()
                                } else {
                                    format!("{}×{}", c.width, c.height)
                                };
                                let mut sub = format!("{}@{}:{}  ·  {}", user, c.host, c.port, res);
                                if c.no_password {
                                    sub.push_str("  ·  空密码");
                                }
                                if !c.note.is_empty() {
                                    sub.push_str("  ·  ");
                                    sub.push_str(&c.note);
                                }
                                ui.label(egui::RichText::new(sub).weak().size(12.0));
                                if !c.pwd_ok {
                                    ui.label(
                                        egui::RichText::new(
                                            "⚠ 密码无法解密（可能来自其他电脑/用户），请点「编辑」重新输入",
                                        )
                                        .color(egui::Color32::from_rgb(220, 120, 40))
                                        .size(12.0),
                                    );
                                }
                            });
                            ui.with_layout(
                                egui::Layout::right_to_left(egui::Align::Center),
                                |ui| {
                                    if ui.button("删除").clicked() {
                                        action = Some(Act::Delete(i));
                                    }
                                    if ui.button("复制").clicked() {
                                        action = Some(Act::Copy(i));
                                    }
                                    if ui.button("编辑").clicked() {
                                        action = Some(Act::Edit(i));
                                    }
                                    if ui
                                        .button(egui::RichText::new("连接").strong())
                                        .clicked()
                                    {
                                        action = Some(Act::Connect(i));
                                    }
                                },
                            );
                        });
                    });
                    ui.add_space(4.0);
                }
                if let Some(act) = action {
                    match act {
                        Act::Connect(i) => self.connect(i),
                        Act::Edit(i) => self.open_edit(i),
                        Act::Copy(i) => self.copy_conn(i),
                        Act::Delete(i) => {
                            if let Some(c) = self.conns.get(i) {
                                self.confirm_del = Some(c.id.clone());
                            }
                        }
                    }
                }
            });
        });

        // ---- 编辑对话框 ----
        if self.edit.is_some() {
            let mut open = true;
            let is_new = self
                .edit
                .as_ref()
                .map(|e| e.id.is_empty())
                .unwrap_or(true);
            let title = if is_new { "新建连接" } else { "编辑连接" };
            let mut do_save = false;
            let mut do_quick_connect = false;
            let mut do_cancel = false;
            egui::Window::new(title)
                .collapsible(false)
                .resizable(false)
                .anchor(egui::Align2::CENTER_CENTER, [0.0, 0.0])
                .open(&mut open)
                .show(&ctx, |ui| {
                    if let Some(e) = self.edit.as_mut() {
                        let mut enter_pressed = false;
                        egui::Grid::new("edit_grid")
                            .num_columns(2)
                            .spacing([10.0, 8.0])
                            .show(ui, |ui| {
                                ui.label("名称");
                                let r = ui.add(
                                    egui::TextEdit::singleline(&mut e.name)
                                        .hint_text(if is_new {
                                            "保存时必填；仅连接一次可留空"
                                        } else {
                                            ""
                                        })
                                        .desired_width(280.0),
                                );
                                if r.lost_focus() && ui.input(|i| i.key_pressed(egui::Key::Enter)) {
                                    enter_pressed = true;
                                }
                                ui.end_row();

                                ui.label("主机");
                                let r = ui.add(
                                    egui::TextEdit::singleline(&mut e.host)
                                        .hint_text("IP 或主机名（可带 :端口，不带默认 3389）")
                                        .desired_width(280.0),
                                );
                                if r.lost_focus() && ui.input(|i| i.key_pressed(egui::Key::Enter)) {
                                    enter_pressed = true;
                                }
                                ui.end_row();

                                ui.label("端口");
                                let r = ui.add(
                                    egui::TextEdit::singleline(&mut e.port).desired_width(80.0),
                                );
                                if r.lost_focus() && ui.input(|i| i.key_pressed(egui::Key::Enter)) {
                                    enter_pressed = true;
                                }
                                ui.end_row();

                                ui.label("用户名");
                                let r = ui.add(
                                    egui::TextEdit::singleline(&mut e.user).desired_width(280.0),
                                );
                                if r.lost_focus() && ui.input(|i| i.key_pressed(egui::Key::Enter)) {
                                    enter_pressed = true;
                                }
                                ui.end_row();

                                ui.label("密码");
                                ui.vertical(|ui| {
                                    let hint = if e.no_password {
                                        "空密码（无需输入）"
                                    } else if e.pwd_broken {
                                        "原密码无法解密，请重新输入"
                                    } else if e.had_password {
                                        "已保存，留空则不修改"
                                    } else {
                                        "留空则不存密码（连接时会弹框）"
                                    };
                                    let r = ui.add_enabled(
                                        !e.no_password,
                                        egui::TextEdit::singleline(&mut e.password)
                                            .password(true)
                                            .hint_text(hint)
                                            .desired_width(280.0),
                                    );
                                    if r.lost_focus()
                                        && ui.input(|i| i.key_pressed(egui::Key::Enter))
                                    {
                                        enter_pressed = true;
                                    }
                                    ui.checkbox(&mut e.no_password, "空密码（该账号没有密码）");
                                });
                                ui.end_row();

                                ui.label("分辨率");
                                ui.horizontal(|ui| {
                                    ui.add_enabled(
                                        !e.fullscreen,
                                        egui::TextEdit::singleline(&mut e.width)
                                            .desired_width(64.0),
                                    );
                                    ui.label("×");
                                    ui.add_enabled(
                                        !e.fullscreen,
                                        egui::TextEdit::singleline(&mut e.height)
                                            .desired_width(64.0),
                                    );
                                    egui::ComboBox::from_id_salt("res_preset")
                                        .selected_text("预设")
                                        .show_ui(ui, |ui| {
                                            for (w, h) in PRESETS {
                                                if ui
                                                    .selectable_label(
                                                        false,
                                                        format!("{}×{}", w, h),
                                                    )
                                                    .clicked()
                                                {
                                                    e.width = w.to_string();
                                                    e.height = h.to_string();
                                                }
                                            }
                                        });
                                });
                                ui.end_row();

                                ui.label("全屏");
                                ui.checkbox(&mut e.fullscreen, "全屏模式（忽略上面的分辨率）");
                                ui.end_row();

                                ui.label("备注");
                                let r = ui.add(
                                    egui::TextEdit::singleline(&mut e.note).desired_width(280.0),
                                );
                                if r.lost_focus() && ui.input(|i| i.key_pressed(egui::Key::Enter)) {
                                    enter_pressed = true;
                                }
                                ui.end_row();
                            });
                        if enter_pressed {
                            if is_new && e.name.trim().is_empty() && !e.host.trim().is_empty() {
                                do_quick_connect = true;
                            } else {
                                do_save = true;
                            }
                        }
                        if !e.error.is_empty() {
                            ui.add_space(4.0);
                            ui.colored_label(egui::Color32::from_rgb(220, 90, 70), &e.error);
                        }
                        ui.add_space(8.0);
                        ui.horizontal(|ui| {
                            if ui
                                .add(egui::Button::new(egui::RichText::new("保存").strong()))
                                .clicked()
                            {
                                do_save = true;
                            }
                            if is_new
                                && ui
                                    .button("仅连接一次")
                                    .on_hover_text(
                                        "不写入 connections.json，名称可留空；未填名称时按回车也可直接触发",
                                    )
                                    .clicked()
                            {
                                do_quick_connect = true;
                            }
                            if ui.button("取消").clicked() {
                                do_cancel = true;
                            }
                        });
                    }
                });
            if do_save {
                self.save_edit();
            } else if do_quick_connect {
                self.connect_once_from_edit();
            } else if do_cancel || !open {
                self.edit = None;
            }
        }

        // ---- 删除确认 ----
        if let Some(id) = self.confirm_del.clone() {
            let name = self
                .conns
                .iter()
                .find(|c| c.id == id)
                .map(|c| c.name.clone())
                .unwrap_or_else(|| id.clone());
            let mut open = true;
            let mut do_delete = false;
            let mut do_cancel = false;
            egui::Window::new("确认删除")
                .collapsible(false)
                .resizable(false)
                .anchor(egui::Align2::CENTER_CENTER, [0.0, 0.0])
                .open(&mut open)
                .show(&ctx, |ui| {
                    ui.label(format!("确定删除连接「{}」？", name));
                    ui.add_space(8.0);
                    ui.horizontal(|ui| {
                        if ui
                            .add(egui::Button::new(
                                egui::RichText::new("删除")
                                    .color(egui::Color32::from_rgb(220, 90, 70)),
                            ))
                            .clicked()
                        {
                            do_delete = true;
                        }
                        if ui.button("取消").clicked() {
                            do_cancel = true;
                        }
                    });
                });
            if do_delete {
                self.delete_conn(&id);
                self.confirm_del = None;
            } else if do_cancel || !open {
                self.confirm_del = None;
            }
        }

        // ---- 首次使用引导 ----
        if self.first_run.is_some() {
            let mut do_ok = false;
            let mut do_skip = false;
            egui::Window::new("首次使用")
                .collapsible(false)
                .resizable(false)
                .anchor(egui::Align2::CENTER_CENTER, [0.0, 0.0])
                .show(&ctx, |ui| {
                    if let Some(fr) = self.first_run.as_mut() {
                        ui.label("欢迎使用 RDP 连接管理器。");
                        ui.add_space(6.0);
                        ui.label("可以顺手做两件事（可单独勾选，也可以跳过；之后在窗口底部可随时切换警告开关）：");
                        ui.add_space(6.0);
                        ui.checkbox(&mut fr.create_shortcut, "在桌面创建快捷方式");
                        ui.checkbox(
                            &mut fr.disable_warning,
                            "关闭 .rdp 未知连接警告（需要管理员确认，会弹 UAC）",
                        );
                        ui.add_space(10.0);
                        ui.horizontal(|ui| {
                            if ui
                                .add(egui::Button::new(egui::RichText::new("确定").strong()))
                                .clicked()
                            {
                                do_ok = true;
                            }
                            if ui.button("跳过").clicked() {
                                do_skip = true;
                            }
                        });
                    }
                });
            if do_ok || do_skip {
                let fr = self.first_run.take().unwrap();
                if do_ok {
                    if fr.create_shortcut {
                        match win::create_desktop_shortcut() {
                            Ok(p) => self.set_status(&format!("已创建桌面快捷方式: {}", p), false),
                            Err(e) => self.set_status(&format!("创建快捷方式失败: {}", e), true),
                        }
                    }
                    if fr.disable_warning && !self.warning_disabled {
                        self.toggle_warning(&ctx);
                    }
                }
                self.settings.first_run_done = true;
                save_settings(&self.settings_file, &self.settings);
                if self.conns.is_empty() && self.load_error.is_none() && self.edit.is_none() {
                    self.open_new();
                    ctx.request_repaint();
                }
            }
        }
    }
}

fn main() {
    // 提权模式：以管理员身份运行自身来写/清 HKLM 策略（由界面按钮通过 runas 启动），做完即退，不开窗口
    let args: Vec<String> = std::env::args().collect();
    if args.len() >= 3 && args[1] == "--set-warning" {
        let enable_warning = args[2] == "1";
        std::process::exit(if win::set_warning_policy(enable_warning) { 0 } else { 1 });
    }
    if !win::acquire_single_instance(PAGE_TITLE) {
        return;
    }
    let dir = data_dir();
    let settings = load_settings(&dir.join("settings.json"));
    let (sw, sh) = win::screen_dip_size();
    let w = if sw > 0 { settings.window_w.min(sw as i64) } else { settings.window_w };
    let h = if sh > 0 { settings.window_h.min(sh as i64) } else { settings.window_h };
    let (x, y) = if sw > 0 && sh > 0 {
        (
            ((sw as i64 - w) / 2).max(0) as f32,
            ((sh as i64 - h) / 2).max(0) as f32,
        )
    } else {
        (60.0, 60.0)
    };
    let icon = std::sync::Arc::new(egui::IconData {
        rgba: include_bytes!("../assets/icon_64.rgba").to_vec(),
        width: 64,
        height: 64,
    });
    let options = eframe::NativeOptions {
        viewport: egui::ViewportBuilder::default()
            .with_title(PAGE_TITLE)
            .with_icon(icon)
            .with_inner_size([w as f32, h as f32])
            .with_min_inner_size([720.0, 480.0])
            .with_position([x, y]),
        ..Default::default()
    };
    let res = eframe::run_native(
        PAGE_TITLE,
        options,
        Box::new(move |cc| Ok(Box::new(App::new(cc, dir)))),
    );
    if let Err(e) = res {
        // 没有控制台：把启动错误写到临时目录，便于排查
        let _ = std::fs::write(
            std::env::temp_dir().join("RdpManager").join("startup_error.txt"),
            e.to_string(),
        );
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn dpapi_roundtrip() {
        let b64 = encrypt_password("测试Pass123!").expect("encrypt");
        assert_eq!(decrypt_password(&b64).unwrap(), "测试Pass123!");
        // 乱码密文必须失败而不是 panic
        assert!(decrypt_password("AAAA").is_err());
        assert!(decrypt_password("not-base64!!").is_err());
    }

    #[test]
    fn decrypt_existing_python_data() {
        // Python 版写出的 connections.json（DPAPI 同用户同机）应能直接解开
        let path = Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("..")
            .join("rs_test")
            .join("connections.json");
        if !path.exists() {
            return; // 测试数据不在就跳过
        }
        let conns = load_connections(&path).expect("connections.json 应能解析");
        assert!(!conns.is_empty(), "connections.json 应能解析");
        let c = &conns[0];
        assert_eq!(c.host, "127.0.0.2");
        assert_eq!(c.user, "game");
        let pwd = decrypt_password(&c.password_blob).expect("旧数据密码应能用当前用户解开");
        assert!(!pwd.is_empty());
        // 再加密回去应能解回同一串
        let re = encrypt_password(&pwd).unwrap();
        assert_eq!(decrypt_password(&re).unwrap(), pwd);
    }

    #[test]
    fn rdp_text_branches() {
        let c = Conn {
            id: "t".into(),
            host: "10.0.0.5".into(),
            port: 3389,
            user: "ray".into(),
            width: 1600,
            height: 900,
            password_blob: B64.encode(b"x"),
            ..Default::default()
        };
        // 凭据管理器模式：不写 username / password
        let t = build_rdp_text(&c, true, true);
        assert!(t.contains("full address:s:10.0.0.5\r\n"));
        assert!(!t.contains("username:s:"));
        assert!(!t.contains("password 51:b:"));
        assert!(t.contains("desktopwidth:i:1600"));
        assert!(t.contains("desktopheight:i:900"));
        assert!(t.contains("screen mode id:i:1"));
        assert!(t.contains("winposstr:s:0,1,"));
        // 内嵌密码模式：username + password 成对
        let t = build_rdp_text(&c, false, true);
        assert!(t.contains("username:s:ray"));
        assert!(t.contains("password 51:b:78"));
        assert!(t.contains("prompt for credentials:i:0"));
        // 密码解不开：不写 username，提示弹框
        let t = build_rdp_text(&c, false, false);
        assert!(!t.contains("username:s:"));
        assert!(!t.contains("password 51:b:"));
        assert!(t.contains("prompt for credentials:i:1"));
        // 非 3389 端口 + 全屏
        let mut c2 = c.clone();
        c2.port = 13389;
        c2.fullscreen = true;
        let t = build_rdp_text(&c2, true, true);
        assert!(t.contains("full address:s:10.0.0.5:13389"));
        assert!(t.contains("screen mode id:i:2"));
        assert!(!t.contains("desktopwidth"));
        assert!(!t.contains("winposstr:"));
    }

    #[test]
    fn rdp_file_encoding() {
        let dir = std::env::temp_dir().join(format!("rdp_test_{}", std::process::id()));
        let _ = std::fs::create_dir_all(&dir);
        let p1 = dir.join("a.rdp");
        write_rdp_file(&p1, "full address:s:1.2.3.4\r\n").unwrap();
        assert_eq!(std::fs::read(&p1).unwrap(), b"full address:s:1.2.3.4\r\n");
        let p2 = dir.join("b.rdp");
        write_rdp_file(&p2, "username:s:测试\r\n").unwrap();
        let raw = std::fs::read(&p2).unwrap();
        assert_eq!(&raw[..2], &[0xFF, 0xFE]); // UTF-16 LE BOM
        assert_eq!(raw.len(), 2 + "username:s:测试\r\n".encode_utf16().count() * 2);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn empty_password_conn() {
        // 空密码连接：blob 为空 + no_password=true；launch 时传 cred_ok=false, pwd_valid=false
        let c = Conn {
            id: "e".into(),
            host: "10.0.0.6".into(),
            user: "admin".into(),
            no_password: true,
            ..Default::default()
        };
        assert!(c.password_blob.is_empty());
        let t = build_rdp_text(&c, false, false);
        assert!(t.contains("prompt for credentials:i:1"));
        assert!(!t.contains("username:s:"));
        assert!(!t.contains("password 51:b:"));
        // no_password 会落盘
        let dir = std::env::temp_dir().join(format!("rdp_test_empty_{}", std::process::id()));
        let _ = std::fs::create_dir_all(&dir);
        let cf = dir.join("connections.json");
        save_connections(&cf, std::slice::from_ref(&c)).unwrap();
        let text = std::fs::read_to_string(&cf).unwrap();
        assert!(text.contains("\"no_password\": true"));
        let back = load_connections(&cf).unwrap();
        assert!(back[0].no_password);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn json_roundtrip_and_settings() {
        let dir = std::env::temp_dir().join(format!("rdp_test_json_{}", std::process::id()));
        let _ = std::fs::create_dir_all(&dir);
        let cf = dir.join("connections.json");
        let mut c = Conn {
            id: "abcd1234".into(),
            name: "测试机".into(),
            host: "192.168.1.9".into(),
            user: "u".into(),
            password_blob: encrypt_password("p").unwrap(),
            note: "备注".into(),
            updated_at: "2026-12-28 17:00:00".into(),
            ..Default::default()
        };
        c.pwd_ok = true;
        save_connections(&cf, std::slice::from_ref(&c)).unwrap();
        let text = std::fs::read_to_string(&cf).unwrap();
        assert!(text.contains("\"connections\""));
        assert!(!text.contains("\"pwd_ok\""), "运行期标记不应落盘");
        let back = load_connections(&cf).unwrap();
        assert_eq!(back.len(), 1);
        assert_eq!(back[0].id, "abcd1234");
        assert_eq!(back[0].port, 3389);
        assert_eq!(back[0].width, 1920);
        assert_eq!(back[0].fullscreen, false);

        // 损坏的 JSON 必须返回 Err，而不是静默变空
        let bad = dir.join("bad.json");
        std::fs::write(&bad, "{ broken json").unwrap();
        assert!(load_connections(&bad).is_err());

        // 端口范围与 IPv6/换行清理/host:port 拆分校验
        assert_eq!(clean_port("3389", 3389), 3389);
        assert_eq!(clean_port("70000", 3389), 3389);
        assert_eq!(clean_port("0", 3389), 3389);
        assert_eq!(sanitize_rdp_field("10.0.0.1\r\nfoo"), "10.0.0.1foo");
        assert_eq!(split_host_port("10.144.0.1", "3389"), ("10.144.0.1".into(), 3389));
        assert_eq!(split_host_port("10.144.0.1", ""), ("10.144.0.1".into(), 3389));
        assert_eq!(split_host_port("10.144.0.1", "13389"), ("10.144.0.1".into(), 13389));
        assert_eq!(split_host_port("10.144.0.1:13389", "3389"), ("10.144.0.1".into(), 13389));
        assert_eq!(split_host_port("[fe80::1]:13389", "3389"), ("fe80::1".into(), 13389));
        assert_eq!(split_host_port("fe80::1", "3389"), ("fe80::1".into(), 3389));
        // 连续临时连接生成不同的 .rdp 文件名，避免极短间隔覆写竞态
        let q1 = next_quick_rdp_path(&dir);
        let q2 = next_quick_rdp_path(&dir);
        assert_ne!(q1, q2);
        let ipv6 = Conn {
            host: "fe80::1".into(),
            port: 13389,
            ..Default::default()
        };
        assert!(build_rdp_text(&ipv6, false, false).contains("full address:s:[fe80::1]:13389\r\n"));

        let sf = dir.join("settings.json");
        save_settings(
            &sf,
            &Settings {
                window_w: 1400,
                window_h: 880,
                ..Default::default()
            },
        );
        let st = load_settings(&sf);
        assert_eq!((st.window_w, st.window_h), (1400, 880));
        // 缺字段时用默认值
        let sf2 = dir.join("settings2.json");
        std::fs::write(&sf2, "{}").unwrap();
        let st2 = load_settings(&sf2);
        assert_eq!((st2.window_w, st2.window_h), (1180, 760));
        let _ = std::fs::remove_dir_all(&dir);
    }
}

//! Win32 封装：DPAPI、凭据管理器（CredWriteW/CredDeleteW）、窗口置前、单实例、屏幕 DIP 尺寸、提权与快捷方式。
#![allow(non_snake_case)]

use std::ptr::null_mut;
use std::time::{Duration, Instant};

use windows_sys::Win32::Foundation::{
    CloseHandle, GetLastError, LocalFree, ERROR_ALREADY_EXISTS, HANDLE, HWND, LPARAM, RECT,
};
use windows_sys::Win32::Security::Credentials::{
    CREDENTIALW, CRED_PERSIST_SESSION, CRED_TYPE_GENERIC, CredDeleteW, CredWriteW,
};
use windows_sys::Win32::Security::Cryptography::{
    CRYPT_INTEGER_BLOB, CryptProtectData, CryptUnprotectData,
};
use windows_sys::Win32::System::Com::CoTaskMemFree;
use windows_sys::Win32::System::Threading::{
    AttachThreadInput, CreateMutexW, GetCurrentThreadId, GetExitCodeProcess, INFINITE, OpenProcess,
    PROCESS_QUERY_LIMITED_INFORMATION, QueryFullProcessImageNameW, WaitForSingleObject,
};
use windows_sys::Win32::UI::HiDpi::{AdjustWindowRectExForDpi, GetDpiForSystem};
use windows_sys::Win32::UI::Shell::{
    FOLDERID_Desktop, SEE_MASK_NOCLOSEPROCESS, SHELLEXECUTEINFOW, SHGetKnownFolderPath,
    ShellExecuteExW,
};
use windows_sys::Win32::UI::WindowsAndMessaging::{
    BringWindowToTop, EnumWindows, FindWindowW, GetForegroundWindow, GetSystemMetrics,
    GetWindowTextLengthW, GetWindowThreadProcessId, IsIconic, IsWindowVisible, SM_CXSCREEN,
    SM_CYSCREEN, SPI_GETWORKAREA, SW_HIDE, SW_RESTORE, SetForegroundWindow, ShowWindow,
    SystemParametersInfoW, WS_OVERLAPPEDWINDOW,
};

fn wide(s: &str) -> Vec<u16> {
    s.encode_utf16().chain(std::iter::once(0)).collect()
}

fn zero_bytes(buf: &mut [u8]) {
    for b in buf.iter_mut() {
        unsafe { std::ptr::write_volatile(b, 0) };
    }
    std::sync::atomic::compiler_fence(std::sync::atomic::Ordering::SeqCst);
}

// ---------------- DPAPI ----------------

pub fn dpapi_protect(data: &[u8]) -> Result<Vec<u8>, String> {
    unsafe {
        let in_blob = CRYPT_INTEGER_BLOB {
            cbData: data.len() as u32,
            pbData: data.as_ptr() as *mut u8,
        };
        let mut out_blob = CRYPT_INTEGER_BLOB {
            cbData: 0,
            pbData: null_mut(),
        };
        let ok = CryptProtectData(
            &in_blob,
            std::ptr::null(),
            std::ptr::null(),
            std::ptr::null(),
            std::ptr::null(),
            0,
            &mut out_blob,
        );
        if ok == 0 {
            return Err(format!("CryptProtectData failed: {}", GetLastError()));
        }
        let out = std::slice::from_raw_parts(out_blob.pbData, out_blob.cbData as usize).to_vec();
        LocalFree(out_blob.pbData as *mut core::ffi::c_void);
        Ok(out)
    }
}

pub fn dpapi_unprotect(blob: &[u8]) -> Result<Vec<u8>, String> {
    if blob.is_empty() {
        return Err("empty blob".into());
    }
    unsafe {
        let in_blob = CRYPT_INTEGER_BLOB {
            cbData: blob.len() as u32,
            pbData: blob.as_ptr() as *mut u8,
        };
        let mut out_blob = CRYPT_INTEGER_BLOB {
            cbData: 0,
            pbData: null_mut(),
        };
        let ok = CryptUnprotectData(
            &in_blob,
            null_mut(),
            std::ptr::null(),
            std::ptr::null(),
            std::ptr::null(),
            0,
            &mut out_blob,
        );
        if ok == 0 {
            return Err(format!("CryptUnprotectData failed: {}", GetLastError()));
        }
        let out = std::slice::from_raw_parts(out_blob.pbData, out_blob.cbData as usize).to_vec();
        // 清理系统分配的明文缓冲区再释放
        let raw_slice = std::slice::from_raw_parts_mut(out_blob.pbData, out_blob.cbData as usize);
        zero_bytes(raw_slice);
        LocalFree(out_blob.pbData as *mut core::ffi::c_void);
        Ok(out)
    }
}

// ---------------- 凭据管理器（CredWriteW / CredDeleteW） ----------------

/// 通过 Win32 API 写入 TERMSRV/<host> 通用凭据（会话级，不经命令行暴露明文密码，注销后自动清理）。
pub fn write_termsrv_credential(host: &str, user: &str, password: &str) -> bool {
    let host = host.trim();
    if host.is_empty() {
        return false;
    }
    let mut target_w = wide(&format!("TERMSRV/{}", host));
    let mut user_w = if user.trim().is_empty() {
        Vec::new()
    } else {
        wide(user.trim())
    };
    let mut pwd_bytes: Vec<u8> = password
        .encode_utf16()
        .flat_map(|u| u.to_le_bytes())
        .collect();
    if pwd_bytes.len() > u32::MAX as usize {
        zero_bytes(&mut pwd_bytes);
        return false;
    }
    unsafe {
        let _ = CredDeleteW(target_w.as_ptr(), CRED_TYPE_GENERIC, 0);
        let mut cred: CREDENTIALW = std::mem::zeroed();
        cred.Type = CRED_TYPE_GENERIC;
        cred.TargetName = target_w.as_mut_ptr();
        cred.CredentialBlobSize = pwd_bytes.len() as u32;
        cred.CredentialBlob = if pwd_bytes.is_empty() {
            null_mut()
        } else {
            pwd_bytes.as_mut_ptr()
        };
        cred.Persist = CRED_PERSIST_SESSION;
        if !user_w.is_empty() {
            cred.UserName = user_w.as_mut_ptr();
        }
        let ok = CredWriteW(&cred, 0) != 0;
        zero_bytes(&mut pwd_bytes);
        ok
    }
}

/// 删除 TERMSRV/<host> 通用凭据，避免旧账号凭据干扰空密码或无密码连接。
pub fn delete_termsrv_credential(host: &str) {
    let host = host.trim();
    if host.is_empty() {
        return;
    }
    let target_w = wide(&format!("TERMSRV/{}", host));
    unsafe {
        let _ = CredDeleteW(target_w.as_ptr(), CRED_TYPE_GENERIC, 0);
    }
}

// ---------------- 屏幕 ----------------

/// 当前主屏的 DIP 尺寸（随分辨率/缩放实时变化，不写死）。
pub fn screen_dip_size() -> (i32, i32) {
    unsafe {
        let sw = GetSystemMetrics(SM_CXSCREEN);
        let sh = GetSystemMetrics(SM_CYSCREEN);
        let dpi = GetDpiForSystem();
        let scale = if dpi == 0 { 1.0 } else { dpi as f64 / 96.0 };
        (
            (sw as f64 / scale).round() as i32,
            (sh as f64 / scale).round() as i32,
        )
    }
}

/// 根据目标远程分辨率与当前主屏工作区，计算居中普通窗口的物理像素矩形 (left, top, right, bottom)，
/// 用于写入 `.rdp` 的 `winposstr:s:0,1,left,top,right,bottom`，避免 mstsc 默认最大化贴左上角或拖动缩成小窗。
pub fn centered_rdp_winpos(remote_w: i64, remote_h: i64) -> (i32, i32, i32, i32) {
    let rw = remote_w.clamp(320, 16384) as i32;
    let rh = remote_h.clamp(240, 16384) as i32;
    unsafe {
        let mut work: RECT = std::mem::zeroed();
        let got_work = SystemParametersInfoW(
            SPI_GETWORKAREA,
            0,
            &mut work as *mut RECT as *mut core::ffi::c_void,
            0,
        ) != 0;
        if !got_work || work.right <= work.left || work.bottom <= work.top {
            work = RECT {
                left: 0,
                top: 0,
                right: GetSystemMetrics(SM_CXSCREEN).max(rw + 16),
                bottom: GetSystemMetrics(SM_CYSCREEN).max(rh + 39),
            };
        }
        let dpi = match GetDpiForSystem() {
            0 => 96,
            d => d,
        };
        let mut frame = RECT {
            left: 0,
            top: 0,
            right: rw,
            bottom: rh,
        };
        let (outer_w, outer_h) = if AdjustWindowRectExForDpi(&mut frame, WS_OVERLAPPEDWINDOW, 0, 0, dpi) != 0 {
            (
                (frame.right - frame.left).max(rw + 16),
                (frame.bottom - frame.top).max(rh + 39),
            )
        } else {
            (rw + 16, rh + 39)
        };
        let work_w = work.right - work.left;
        let work_h = work.bottom - work.top;
        let w = outer_w.min(work_w);
        let h = outer_h.min(work_h);
        let left = work.left + ((work_w - w) / 2).max(0);
        let top = work.top + ((work_h - h) / 2).max(0);
        (left, top, left + w, top + h)
    }
}

// ---------------- 窗口置前 ----------------

struct EnumCtx {
    pid: u32,
    hit: HWND,
}

unsafe extern "system" fn enum_proc(hwnd: HWND, lparam: LPARAM) -> i32 {
    let ctx = unsafe { &mut *(lparam as *mut EnumCtx) };
    unsafe {
        if IsWindowVisible(hwnd) != 0 {
            let mut wpid: u32 = 0;
            GetWindowThreadProcessId(hwnd, &mut wpid);
            if wpid == ctx.pid && GetWindowTextLengthW(hwnd) > 0 {
                ctx.hit = hwnd;
                return 0; // 停止枚举
            }
        }
    }
    1
}

pub fn find_window(pid: u32) -> HWND {
    let mut ctx = EnumCtx {
        pid,
        hit: null_mut(),
    };
    unsafe {
        EnumWindows(Some(enum_proc), &mut ctx as *mut EnumCtx as LPARAM);
    }
    ctx.hit
}

pub fn bring_to_front(hwnd: HWND) {
    if hwnd.is_null() {
        return;
    }
    unsafe {
        let fg = GetForegroundWindow();
        let mut fg_tid: u32 = 0;
        if !fg.is_null() {
            fg_tid = GetWindowThreadProcessId(fg, null_mut());
        }
        let cur = GetCurrentThreadId();
        let mut attached = false;
        if fg_tid != 0 && fg_tid != cur {
            attached = AttachThreadInput(cur, fg_tid, 1) != 0;
        }
        if IsIconic(hwnd) != 0 {
            ShowWindow(hwnd, SW_RESTORE);
        }
        BringWindowToTop(hwnd);
        SetForegroundWindow(hwnd);
        if attached {
            AttachThreadInput(cur, fg_tid, 0);
        }
    }
}

/// 等 mstsc 窗口出现后把它提到前台（避免被管理器窗口挡住）。
pub fn foreground_when_ready(pid: u32, timeout: Duration) {
    let start = Instant::now();
    while start.elapsed() < timeout {
        let hwnd = find_window(pid);
        if !hwnd.is_null() {
            std::thread::sleep(Duration::from_millis(150));
            bring_to_front(hwnd);
            return;
        }
        std::thread::sleep(Duration::from_millis(300));
    }
}

// ---------------- 单实例 ----------------

/// 返回 true 表示当前是唯一实例；false 表示已有实例（已尝试把它的窗口提到前台）。
pub fn acquire_single_instance(title: &str) -> bool {
    unsafe {
        let name: Vec<u16> = "Local\\RdpManagerSingleInstance_v1\0"
            .encode_utf16()
            .collect();
        let h = CreateMutexW(std::ptr::null(), 0, name.as_ptr());
        if h.is_null() {
            return true; // 互斥体都建不了就放行，不拦用户
        }
        if GetLastError() == ERROR_ALREADY_EXISTS {
            CloseHandle(h);
            let t = wide(title);
            let hwnd = FindWindowW(std::ptr::null(), t.as_ptr());
            if !hwnd.is_null() {
                bring_to_front(hwnd);
            }
            return false;
        }
        // 不关闭句柄：进程退出时系统自动释放
        let _ = h as HANDLE;
        true
    }
}

// ---------------- 进程路径（仅用于排查/日志） ----------------

#[allow(dead_code)]
pub fn proc_exe(pid: u32) -> String {
    unsafe {
        let h = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, 0, pid);
        if h.is_null() {
            return String::new();
        }
        let mut buf = [0u16; 1024];
        let mut size: u32 = buf.len() as u32;
        let ok = QueryFullProcessImageNameW(h, 0, buf.as_mut_ptr(), &mut size);
        CloseHandle(h);
        if ok == 0 {
            return String::new();
        }
        String::from_utf16_lossy(&buf[..size as usize])
    }
}

// ---------------- 未知连接警告策略（HKLM，写需要管理员） ----------------

const POLICY_KEY: &str = "SOFTWARE\\Policies\\Microsoft\\Windows NT\\Terminal Services\\Client";
const POLICY_VALUE: &str = "RedirectionWarningDialogVersion";
const LOCAL_DEVICES_KEY: &str = "Software\\Microsoft\\Terminal Server Client\\LocalDevices";

/// 写入当前用户 LocalDevices 位掩码（0xFFFF），让 mstsc 对该主机不再重复弹“未知发布者”警告（无需管理员权限）。
pub fn trust_local_device(addr: &str, host: &str) {
    use windows::Win32::System::Registry::{HKEY_CURRENT_USER, REG_DWORD, RegSetKeyValueW};
    use windows::core::PCWSTR;
    let key = wide(LOCAL_DEVICES_KEY);
    let mask: u32 = 0xFFFF;
    let mut names: Vec<&str> = Vec::new();
    let addr = addr.trim();
    let host = host.trim();
    if !addr.is_empty() {
        names.push(addr);
    }
    if !host.is_empty() && host != addr {
        names.push(host);
    }
    unsafe {
        for name in names {
            let name_w = wide(name);
            let _ = RegSetKeyValueW(
                HKEY_CURRENT_USER,
                PCWSTR(key.as_ptr()),
                PCWSTR(name_w.as_ptr()),
                REG_DWORD.0,
                Some(&mask as *const u32 as *const core::ffi::c_void),
                4,
            );
        }
    }
}

/// 写入 HKCU\Software\Microsoft\Terminal Server Client\Servers\<host>\UsernameHint，用于空密码连接预填用户名。
pub fn set_username_hint(host: &str, user: &str) {
    use windows::Win32::System::Registry::{HKEY_CURRENT_USER, REG_SZ, RegSetKeyValueW};
    use windows::core::PCWSTR;
    let host = host.trim();
    let user = user.trim();
    if host.is_empty() || user.is_empty() {
        return;
    }
    let key = wide(&format!(
        "Software\\Microsoft\\Terminal Server Client\\Servers\\{}",
        host
    ));
    let name = wide("UsernameHint");
    let val = wide(user);
    let byte_len = (val.len() * 2) as u32;
    unsafe {
        let _ = RegSetKeyValueW(
            HKEY_CURRENT_USER,
            PCWSTR(key.as_ptr()),
            PCWSTR(name.as_ptr()),
            REG_SZ.0,
            Some(val.as_ptr() as *const core::ffi::c_void),
            byte_len,
        );
    }
}

/// 当前策略：true = 未知连接警告已关闭（RedirectionWarningDialogVersion = 1）；false = 警告开启
pub fn warning_disabled() -> bool {
    use windows::Win32::Foundation::ERROR_SUCCESS;
    use windows::Win32::System::Registry::{HKEY_LOCAL_MACHINE, RRF_RT_REG_DWORD, RegGetValueW};
    use windows::core::PCWSTR;
    let key = wide(POLICY_KEY);
    let name = wide(POLICY_VALUE);
    unsafe {
        let mut val: u32 = 0;
        let mut size: u32 = 4;
        let r = RegGetValueW(
            HKEY_LOCAL_MACHINE,
            PCWSTR(key.as_ptr()),
            PCWSTR(name.as_ptr()),
            RRF_RT_REG_DWORD,
            None,
            Some(&mut val as *mut u32 as *mut core::ffi::c_void),
            Some(&mut size),
        );
        r == ERROR_SUCCESS && val == 1
    }
}

/// enable_warning = true：恢复警告（删除策略值）；false：关闭警告（写 1）。需管理员权限才成功。
pub fn set_warning_policy(enable_warning: bool) -> bool {
    use windows::Win32::Foundation::{ERROR_FILE_NOT_FOUND, ERROR_SUCCESS};
    use windows::Win32::System::Registry::{
        HKEY_LOCAL_MACHINE, REG_DWORD, RegDeleteKeyValueW, RegSetKeyValueW,
    };
    use windows::core::PCWSTR;
    let key = wide(POLICY_KEY);
    let name = wide(POLICY_VALUE);
    unsafe {
        if enable_warning {
            let r = RegDeleteKeyValueW(
                HKEY_LOCAL_MACHINE,
                PCWSTR(key.as_ptr()),
                PCWSTR(name.as_ptr()),
            );
            r == ERROR_SUCCESS || r == ERROR_FILE_NOT_FOUND
        } else {
            let v: u32 = 1;
            let r = RegSetKeyValueW(
                HKEY_LOCAL_MACHINE,
                PCWSTR(key.as_ptr()),
                PCWSTR(name.as_ptr()),
                REG_DWORD.0,
                Some(&v as *const u32 as *const core::ffi::c_void),
                4,
            );
            r == ERROR_SUCCESS
        }
    }
}

/// 以管理员身份运行自身并等待子进程退出（请在后台线程调用，避免阻塞 UI）。
/// 返回 Ok(true) 表示子进程退出码为 0；Ok(false) 表示写入失败；Err 表示 UAC 被取消或启动失败。
pub fn run_elevated_and_wait(args: &str) -> Result<bool, String> {
    let exe = std::env::current_exe().map_err(|e| format!("无法获取程序路径: {}", e))?;
    let exe_s = exe.to_string_lossy().to_string();
    let verb = wide("runas");
    let file = wide(&exe_s);
    let params = wide(args);
    unsafe {
        let mut sei: SHELLEXECUTEINFOW = std::mem::zeroed();
        sei.cbSize = std::mem::size_of::<SHELLEXECUTEINFOW>() as u32;
        sei.fMask = SEE_MASK_NOCLOSEPROCESS;
        sei.lpVerb = verb.as_ptr();
        sei.lpFile = file.as_ptr();
        sei.lpParameters = params.as_ptr();
        sei.nShow = SW_HIDE;
        if ShellExecuteExW(&mut sei) == 0 {
            return Err("未获得管理员授权（UAC 已取消），未修改".into());
        }
        if !sei.hProcess.is_null() {
            WaitForSingleObject(sei.hProcess, INFINITE);
            let mut exit_code: u32 = 1;
            GetExitCodeProcess(sei.hProcess, &mut exit_code);
            CloseHandle(sei.hProcess);
            Ok(exit_code == 0)
        } else {
            Ok(true)
        }
    }
}

/// 获取当前用户的真实桌面目录（兼容 OneDrive 重定向与自定义桌面位置）。
fn desktop_dir() -> Result<String, String> {
    unsafe {
        let mut raw: *mut u16 = null_mut();
        let hr = SHGetKnownFolderPath(&FOLDERID_Desktop, 0, null_mut(), &mut raw);
        if hr == 0 && !raw.is_null() {
            let mut len = 0usize;
            while *raw.add(len) != 0 {
                len += 1;
            }
            let s = String::from_utf16_lossy(std::slice::from_raw_parts(raw, len));
            CoTaskMemFree(raw as *const core::ffi::c_void);
            if !s.is_empty() {
                return Ok(s);
            }
        }
    }
    std::env::var("USERPROFILE")
        .map(|u| format!("{}\\Desktop", u))
        .map_err(|_| "找不到桌面目录".into())
}

/// 在桌面创建指向本 exe 的快捷方式（IShellLinkW + IPersistFile）。
pub fn create_desktop_shortcut() -> Result<String, String> {
    use windows::Win32::System::Com::{
        CLSCTX_INPROC_SERVER, COINIT_APARTMENTTHREADED, CoCreateInstance, CoInitializeEx,
        CoUninitialize, IPersistFile,
    };
    use windows::Win32::UI::Shell::{IShellLinkW, ShellLink};
    use windows::core::{Interface, PCWSTR};
    let exe = std::env::current_exe().map_err(|e| e.to_string())?;
    let exe_s = exe.to_string_lossy().to_string();
    let dir_s = exe
        .parent()
        .map(|p| p.to_string_lossy().to_string())
        .unwrap_or_default();
    let desktop = desktop_dir()?;
    let lnk = format!("{}\\RDP 管理器.lnk", desktop);
    let exe_w = wide(&exe_s);
    let dir_w = wide(&dir_s);
    let lnk_w = wide(&lnk);
    let desc_w = wide("RDP 连接管理器");
    unsafe {
        let hr = CoInitializeEx(None, COINIT_APARTMENTTHREADED);
        let need_uninit = hr.is_ok();
        let res = (|| -> Result<(), String> {
            let link: IShellLinkW = CoCreateInstance(&ShellLink, None, CLSCTX_INPROC_SERVER)
                .map_err(|e| e.to_string())?;
            link.SetPath(PCWSTR(exe_w.as_ptr()))
                .map_err(|e| e.to_string())?;
            let _ = link.SetWorkingDirectory(PCWSTR(dir_w.as_ptr()));
            let _ = link.SetIconLocation(PCWSTR(exe_w.as_ptr()), 0);
            let _ = link.SetDescription(PCWSTR(desc_w.as_ptr()));
            let pf: IPersistFile = link.cast().map_err(|e| e.to_string())?;
            pf.Save(PCWSTR(lnk_w.as_ptr()), true)
                .map_err(|e| e.to_string())?;
            Ok(())
        })();
        if need_uninit {
            CoUninitialize();
        }
        res?;
    }
    Ok(lnk)
}

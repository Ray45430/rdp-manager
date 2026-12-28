//! 把 assets/icon.ico 作为 Windows 资源嵌入 exe。
//! - MSVC 工具链：优先调用 Windows SDK 的 rc.exe 编译为 .res 并交给链接器；
//! - GNU/MinGW 工具链：调用 windres（若本机缺 gcc 预处理器 cc1，则使用 assets/rc_preprocess.py 透传）。
use std::path::{Path, PathBuf};
use std::process::Command;

fn find_windows_sdk_rc() -> Option<PathBuf> {
    let kits_bin = Path::new(r"C:\Program Files (x86)\Windows Kits\10\bin");
    let entries = std::fs::read_dir(kits_bin).ok()?;
    let mut versions: Vec<PathBuf> = entries
        .filter_map(|e| e.ok().map(|x| x.path()))
        .filter(|p| p.is_dir())
        .collect();
    versions.sort();
    for dir in versions.into_iter().rev() {
        let rc = dir.join("x64").join("rc.exe");
        if rc.is_file() {
            return Some(rc);
        }
    }
    None
}

fn compile_with_rc(assets: &Path, rc_path: &Path, out: &Path) -> bool {
    let out_res = out.join("icon.res");
    let mut candidates: Vec<PathBuf> = vec![PathBuf::from("rc.exe")];
    if let Some(sdk_rc) = find_windows_sdk_rc() {
        candidates.push(sdk_rc);
    }
    for exe in candidates {
        let status = Command::new(&exe)
            .current_dir(assets)
            .args([
                "/nologo",
                "/fo",
                &out_res.to_string_lossy(),
                &rc_path.to_string_lossy(),
            ])
            .status();
        if matches!(status, Ok(s) if s.success()) {
            println!("cargo:rustc-link-arg={}", out_res.display());
            return true;
        }
    }
    false
}

fn compile_with_windres(assets: &Path, rc_path: &Path, out: &Path) -> bool {
    let pp = assets.join("rc_preprocess.py");
    let out_obj = out.join("icon.o");
    let status = Command::new("windres")
        .args([
            "--preprocessor=python",
            &format!("--preprocessor-arg={}", pp.display()),
            "-I",
            &assets.to_string_lossy(),
            "-i",
            &rc_path.to_string_lossy(),
            "-O",
            "coff",
            "-o",
            &out_obj.to_string_lossy(),
        ])
        .status();
    if matches!(status, Ok(s) if s.success()) {
        println!("cargo:rustc-link-arg={}", out_obj.display());
        return true;
    }
    let fallback = Command::new("windres")
        .args([
            "-I",
            &assets.to_string_lossy(),
            "-i",
            &rc_path.to_string_lossy(),
            "-O",
            "coff",
            "-o",
            &out_obj.to_string_lossy(),
        ])
        .status();
    if matches!(fallback, Ok(s) if s.success()) {
        println!("cargo:rustc-link-arg={}", out_obj.display());
        return true;
    }
    false
}

fn main() {
    println!("cargo:rerun-if-changed=assets/icon.ico");
    println!("cargo:rerun-if-changed=assets/icon.rc");
    println!("cargo:rerun-if-changed=assets/rc_preprocess.py");

    if std::env::var("CARGO_CFG_TARGET_OS").as_deref() != Ok("windows") {
        return;
    }
    let manifest = PathBuf::from(std::env::var("CARGO_MANIFEST_DIR").unwrap());
    let out = PathBuf::from(std::env::var("OUT_DIR").unwrap());
    let assets = manifest.join("assets");
    let rc_path = assets.join("icon.rc");
    let target_env = std::env::var("CARGO_CFG_TARGET_ENV").unwrap_or_default();

    let ok = if target_env == "msvc" {
        compile_with_rc(&assets, &rc_path, &out) || compile_with_windres(&assets, &rc_path, &out)
    } else {
        compile_with_windres(&assets, &rc_path, &out) || compile_with_rc(&assets, &rc_path, &out)
    };
    if !ok {
        println!("cargo:warning=failed to compile icon.rc; exe icon resource not embedded");
    }
}

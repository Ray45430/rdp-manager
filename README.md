# RDP 连接管理器（Rust 便携版）

轻量级 Windows 远程桌面（RDP）连接管理器，基于 Rust + `eframe`/`egui` 构建。界面负责管理主机地址、分辨率与凭证，实际连接交由系统原生 `mstsc.exe` 发起。

## 特性

- **单文件便携**：主程序 `RDP管理器.exe`（Win10/11 x64，无需运行库），配置默认存放在同目录（可用 `RDP_MANAGER_DIR` 覆盖）
- **凭证安全**：
  - 本地 `connections.json` 仅存 Windows DPAPI（当前用户）密文，不落明文
  - 连接时通过 Win32 `CredWriteW` 写入会话级 `TERMSRV/<host>` 凭据（不经命令行传明文，注销自动清理）
  - 换机/换用户无法解密时自动标记提示，不会静默报错或丢失配置
- **实用细节**：搜索过滤、空白列表启动自动弹出「新建连接」、支持「仅连接一次」（不落盘配置，名称可留空）、主机框自动拆分 `IP:端口`（不带端口默认 3389）、分辨率预设/全屏（非全屏自动居中普通窗口打开，不贴左上角、拖动不缩成小窗）、空密码账号用户名预填、窗口尺寸自动记忆与居中、单实例置前、底部一键切换 `.rdp` 未知连接警告（HKLM 策略）

## 目录结构

- `rs/`：Rust 源码与图标资源
- `使用说明.txt`：中文使用说明
- `关闭未知连接警告.bat`：手动写 HKLM 策略的备用脚本
- `.github/workflows/build.yml`：Windows x64 自动测试与构建工作流

## 本地构建

在 Windows（MSVC 或 MinGW Rust 工具链）下：

```powershell
cd rs
cargo test
cargo build --release
```

产物位于 `rs/target/release/rdp-manager.exe`（可重命名为 `RDP管理器.exe`）。

## 安全说明

- `.rdp` 中默认写入 `authentication level:i:0`（跳过服务器证书校验告警），适合可信内网/自建环境；在不可信公网使用时请注意中间人风险。
- “免未知发布者弹窗”由两部分配合实现：
  1. 每次连接前自动写入当前用户 `HKCU\Software\Microsoft\Terminal Server Client\LocalDevices\<host> = 0xFFFF`（无需管理员权限），免去每台主机首次/重复弹出“无法识别此远程连接的发布者”提示。
  2. 底部“关闭警告”开关写入系统级策略 `HKLM\SOFTWARE\Policies\Microsoft\Windows NT\Terminal Services\Client\RedirectionWarningDialogVersion = 1`，用于在新版 Windows 11（24H2/25H2/26H2）上回退经典弹窗机制使 `LocalDevices` 生效，可随时恢复默认。

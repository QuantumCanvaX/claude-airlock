# Claude Airlock (Windows 版) — 完整安装指引

> 适用系统：**Windows 10（21H2 及以上）/ Windows 11**，支持 **x64（Intel / AMD）** 与 **ARM64（骁龙 / Surface）**。  
> 本文覆盖：**图形化一键安装包（Setup.exe）**、**绿色便携包（Portable.zip）**、**从源码编译安装**，以及配套的 **Clash 防 DNS 泄露** 与 **Windows 防火墙零直连** 部署步骤。

---

## 一、安装前环境核对

| 组件 | 是否必需 | 说明 |
| --- | :---: | --- |
| **Windows 10 21H2+ / Windows 11** | 必需 | 64 位系统（`x64` 或 `arm64`） |
| **Clash Verge Rev** 或 **Mihomo Party** | 必需 | 推荐开启全局模式（Global）并选定固定海外落地节点；支持 Named Pipe 与回环 TCP 控制器 |
| **Microsoft Edge WebView2 Runtime** | 推荐（Win11 已预装） | Windows 11 及新版 Windows 10 已内置；即使极少数精简版系统未安装，程序也会自动降级为 Edge/Chrome 独立应用窗口，零白屏 |
| **Windows Defender 防火墙（系统内置）** | 推荐（可选） | 无需任何第三方防火墙软件，直接使用 Windows 内核级 WFP 封堵非 `127.0.0.1:17897` 外网直连 |
| **Claude 桌面端 / Claude Code CLI** | 按需 | 支持官方 Claude Desktop（`%LOCALAPPDATA%\AnthropicClaude` / `Programs\Claude`）与 Claude Code CLI（`claude.exe` / `npm claude.cmd`） |

> 💡 **如何确认我的 Windows 电脑是 `x64` 还是 `arm64`？**  
> 按 **`Win + I`** 打开「设置 → 系统 → 系统信息」，查看「系统类型」：  
> - 显示 **“基于 x64 的处理器”**（绝大多数 Intel / AMD 电脑）→ 选择 **`Windows-x64`**  
> - 显示 **“基于 ARM 的处理器”**（高通骁龙 / Surface ARM）→ 选择 **`Windows-arm64`**

---

## 二、方式一：图形化一键安装向导（推荐 · 零配置）

### 1. 获取并校验安装包
前往本仓库的 **[GitHub Releases 页面](https://github.com/QuantumCanvaX/claude-airlock/releases)** 下载对应安装包：
- **`Claude-Airlock-0.0.2-Windows-x64-Setup.exe`**

可选：在 PowerShell 中校验 SHA-256 指纹与 `SHA256SUMS.txt` 一致：
```powershell
Get-FileHash .\Claude-Airlock-0.0.2-Windows-x64-Setup.exe -Algorithm SHA256
Get-Content .\SHA256SUMS.txt
```

### 2. 双击运行安装向导
1. 双击 **`Claude-Airlock-0.0.2-Windows-x64-Setup.exe`**。
2. **关于 Windows Defender SmartScreen 蓝色提示**：  
   本项目为纯免费开源工具，未使用付费商业 EV 代码签名证书。若首次打开系统弹出“Windows 已保护你的电脑”，点击 **「更多信息（More info）」→「仍要运行（Run anyway）」** 即可。
3. 本安装包采用**当前用户级安装（无需管理员 UAC 弹窗）**，默认安装路径为：
   ```text
   %LOCALAPPDATA%\Programs\Claude Airlock\
   ```
4. 安装完成后将自动创建：
   - 桌面快捷方式：**「Claude护盾」**
   - 开始菜单文件夹：**`Claude Airlock`**（含主程序、快速开始说明与卸载程序）
   - 配套脚本目录：`%LOCALAPPDATA%\Programs\Claude Airlock\scripts\`（内置防火墙脚本与 Clash DNS 覆写脚本）
5. 勾选 **「立即启动 Claude护盾 (AEGIS GATE)」** 点击完成即可打开主界面。

---

## 三、方式二：纯绿色便携版（Portable · 免安装 / 零写注册表 / 零写 AppData）

适合希望**解压即用、U 盘随拷随走、不写入系统注册表与 `%LOCALAPPDATA%`、删目录即零残留彻底卸载**的用户（也提供原生 ARM64 绿色版）：

1. 从 **[GitHub Releases 页面](https://github.com/QuantumCanvaX/claude-airlock/releases)** 下载绿色便携压缩包，并解压到任意可写目录（例如 `D:\Tools\ClaudeAirlock\`，**请勿放入只读的 `C:\Program Files`**）：
   - x64 绿色压缩包：`Claude-Airlock-0.0.2-Windows-x64-Portable.zip`
   - ARM64 绿色压缩包：`Claude-Airlock-0.0.2-Windows-arm64-Portable.zip`
2. 绿色目录结构：
   ```text
   Claude-Airlock-0.0.2-Windows-x64-Green/
   ├── ClaudeAirlock.exe                  # 单文件原生可执行程序（内嵌图标、Manifest、WebView2 加载器与 UI）
   ├── .portable                          # 绿色便携模式触发标记（存在此文件或 data\ 即自动启用纯目录自包含）
   ├── Start-Green.bat                    # 可选快捷入口（显式传入 --portable 参数启动）
   ├── README-PORTABLE.txt                # 绿色版中文快速说明（UTF-8 BOM + CRLF，记事本零乱码）
   ├── data/                              # 全部配置 (config.json)、缓存、脱敏日志 (logs\) 与 WebView2 数据均存于此！
   ├── LICENSE
   ├── scripts/
   │   ├── setup-windows-firewall.ps1     # Windows 防火墙零直连规则一键脚本
   │   ├── print-firewall-paths.ps1       # 本机路径只读诊断脚本
   │   └── clash-dns-override.js          # Clash 防 DNS 泄露全局扩展脚本
   └── docs/                              # 完整安装、操作与防火墙指南
   ```
3. 双击 **`ClaudeAirlock.exe`**（或 **`Start-Green.bat`**）即可运行：
   - 左上角版本号自动显示 **`v0.0.2 · 绿色版`**，设置页也会明确提示数据保存在 `.\data\`；
   - **零写系统盘 AppData、零写注册表、零创建开始菜单**；
   - 升级时保留 `data\` 目录、替换 `ClaudeAirlock.exe` 即可；不需要时先解除双端锁定与防火墙规则，直接删除整个文件夹即 0 残留彻底清理。

---

## 四、方式三：从源码一键编译与安装（零 SmartScreen 拦截）

### A. 在 Windows 本机直接编译安装
前置依赖：**Go 1.26+**（[go.dev/dl](https://go.dev/dl/)；Go 1.25+ 在默认 `GOTOOLCHAIN=auto` 且可联网时也会自动拉取），**无需安装 Visual Studio / MinGW / C 编译器**（`CGO_ENABLED=0` 纯 Go 编译）：

```powershell
git clone https://github.com/QuantumCanvaX/claude-airlock.git
cd claude-airlock
powershell -ExecutionPolicy Bypass -File .\install.ps1
# 或直接进入 windows 子目录运行：
# cd windows; powershell -ExecutionPolicy Bypass -File .\install.ps1
```

> 💡 如国内网络拉取 Go 依赖较慢，可先执行 `go env -w GOPROXY=https://goproxy.cn,direct` 再运行 `install.ps1`。

`install.ps1` 会自动完成：
1. 检查 Go 工具链并识别本机 `amd64` / `arm64` 架构；
2. 零 CGO 编译原生 GUI 程序 `ClaudeAirlock.exe`；
3. 运行全量单元测试与 **T2~T5 隔离自测套件**（0 外网探测、0 线上写入）；
4. 安全安装到 `%LOCALAPPDATA%\Programs\Claude Airlock\`，创建桌面与开始菜单快捷方式并启动。

常用可选参数：
```powershell
# 仅编译与自测，不安装（DryRun）
powershell -ExecutionPolicy Bypass -File .\install.ps1 -DryRun

# 跳过测试直接安装且不自动打开
powershell -ExecutionPolicy Bypass -File .\install.ps1 -SkipTests -NoOpen
```

### B. 在 macOS / Linux 上交叉编译全套 Windows 安装包
前置依赖：Go 1.26+（或 Go 1.25+ 自动工具链）、NSIS（`brew install makensis`）、可选 `mingw-w64`（用于编译图标 `.syso`）：
```bash
cd claude-airlock/windows
chmod +x ./scripts/package-release.sh
./scripts/package-release.sh
```
构建产物将输出到 `windows/dist/0.0.2/`，包含 `Setup.exe`、`x64-Portable.zip`、`arm64-Portable.zip` 与 `SHA256SUMS.txt`。

---

## 五、配套环境加固（建议安装后 2 分钟完成）

### 1. 配置 Clash 防 DNS 泄露（确保第 06 项与第 07 项全绿）
1. 打开 **Clash Verge Rev** → 左侧 **「订阅（Profiles）」** → 点击顶部 **「全局扩展脚本（Global Extend Script）」**；
2. 将安装目录下的 [`scripts/clash-dns-override.js`](../scripts/clash-dns-override.js) 内容完整粘贴进去并保存；
3. 重载当前订阅配置。

> **Windows 53 端口冲突提示**：若本机启用了 Windows 移动热点（ICS）、Hyper-V 或 WSL 占用了 `127.0.0.1:53`，只需将脚本中的 `listen: "127.0.0.1:53"` 改为 **`"127.0.0.1:1053"`** 即可，Claude Airlock 会自动从 Clash YAML 读取实际监听端口，无需任何额外设置。

### 2. 部署 Windows Defender 防火墙零直连规则（确保第 09 项全绿）
方式 A（界面一键操作）：在 Claude Airlock 设置中开启 **「要求 Windows 防火墙零直连规则在线（第 09 项）」**，保存重检后在第 09 项点击 **「🛡️ 一键部署防火墙规则」** 并在 UAC 弹窗点击「是」。

方式 B（命令行手动操作）：以**管理员身份运行 PowerShell**，进入安装目录执行：
```powershell
powershell -ExecutionPolicy Bypass -File ".\scripts\setup-windows-firewall.ps1" -Action Install
```
详见 [`docs/WINDOWS-FIREWALL-RULES.md`](WINDOWS-FIREWALL-RULES.md)。

---

## 六、彻底卸载与恢复原版 Claude 权限

1. **先解除双端程序锁**：打开「Claude护盾」，点击左下角 **「双端已强制锁定 → 切换」**，使其变为解锁状态（确保恢复原版 `Claude.exe` / `claude.exe` 的 NTFS 执行权限）。
2. **移除 Windows 防火墙规则（如曾部署）**：以管理员 PowerShell 运行：
   ```powershell
   powershell -ExecutionPolicy Bypass -File "$env:LOCALAPPDATA\Programs\Claude Airlock\scripts\setup-windows-firewall.ps1" -Action Remove
   ```
3. **卸载主程序**：在 Windows「设置 → 应用 → 已安装的应用」中找到 **「Claude护盾 (Claude Airlock)」** 点击卸载，或运行安装目录下的 `Uninstall.exe`。
4. **清除个人配置（可选）**：如需连同个人白名单与日志彻底删除，手动删除目录：
   ```text
   %LOCALAPPDATA%\ClaudeAirlock
   ```

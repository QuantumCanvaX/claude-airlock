<div align="center">
  <img src="docs/screenshots/app_icon.png" width="128" height="128" alt="Claude Airlock Logo" />
  <h1>Claude Airlock for Windows</h1>
  <p><strong>A fail-closed Windows airlock &amp; proxy gatekeeper for Claude Desktop and Claude Code</strong></p>
  <p>Windows 10/11 原生双层防直连安全气闸（Claude护盾 · 127.0.0.1:17897 独占门禁 · WFP 防火墙 · 五层看门狗）</p>
  <p>
    <img alt="Platform" src="https://img.shields.io/badge/Windows-10%2F11%20(x64%20%26%20arm64)-0C937E?style=flat-square" />
    <img alt="Go" src="https://img.shields.io/badge/Go-Pure%20Go%20%2B%20WebView2%20(CGO%3D0)-2D6FE7?style=flat-square" />
    <img alt="Release" src="https://img.shields.io/badge/Release-v0.0.2-10B981?style=flat-square" />
    <img alt="License" src="https://img.shields.io/badge/License-MIT-0E9E6C?style=flat-square" />
  </p>
</div>

---

**Claude Airlock for Windows（Claude护盾 · AEGIS GATE）** 是针对 Windows 10/11 深度原生实现的双层防直连安全气闸，与 macOS 原版 `claude-airlock` 保持 100% 功能与 Aura Bento 液态玻璃美学对齐，专为配合 **Clash Verge Rev / Mihomo Party / Clash Nyanpasu** 与 **Windows Defender 内核防火墙（WFP）** 使用而设计：

- **启动前 9 重 Fail-Closed 门禁**：逐项校验 Clash 核心进程（`CreateToolhelp32Snapshot`）、多订阅白名单（支持 Named Pipe 与回环 TCP 控制器）、Windows WinINet 系统代理 / Wintun 虚拟网卡、多源出口 IP（严格锁定回环代理、零直连回退）、`ip.net.coffee` 声誉参考分、纯 Go RFC 1035 Clash DNS 出口抽检（无需外部 `dig.exe`）、网卡公网 IPv6 收敛、固定叶子节点路由与 Windows Defender 防火墙零直连规则；任一异常即硬拦截。
- **桌面端 + 终端 CLI 双端 NTFS ACL 强制锁**：直接通过 Win32 `advapi32.dll` 为用户目录下的 `Claude.exe`、`claude.exe`、`claude.cmd`/`claude.ps1` 添加当前用户 `DENY FILE_EXECUTE` 访问控制项（**无需管理员权限**），杜绝忘开代理误双击或终端裸奔直连。
- **独占门禁 `SO_EXCLUSIVEADDRUSE` + Windows Job Object + 五层看门狗**：独占绑定 `127.0.0.1:17897` 防本地端口劫持；所有受管桌面端与多项目终端（Windows Terminal / PowerShell 7 / PowerShell / CMD）纳管于 **Windows Job Object**（`KILL_ON_JOB_CLOSE`）；结合 `RegNotifyChangeKeyValue`、`WaitForSingleObject`、订阅文件监听、250ms 零子进程快检（1500ms 失联硬熔断）与 15s 同链路出口复查，异常发生时微秒级发送 **TCP RST（`SO_LINGER=0`）** 并冻结终止整个进程树（**绝不关闭 Clash**）。
- **Windows 原生 WFP 内核防火墙（零第三方软件）**：通过反选非回环地址段 + `127.0.0.1` 端口围栏规则组 `ClaudeAirlock-ZeroDirect`，在 Windows 内核层封死一切绕过 `127.0.0.1:17897` 的直连与 Squirrel `Update.exe` 静默更新。
- **Aura Bento 液态玻璃双栏界面**：单文件 Go + Edge WebView2 渲染（零 CGO，自动同步 Windows 深浅色标题栏，缺失 WebView2 时自动降级 Edge 独立应用窗），支持明亮（珠光瓷白）/ 黑夜（深曜石）丝滑切换。

---

## 界面预览（明亮默认 & 黑夜模式 & 设置面板）

> 以下展示图均由本程序 `--ui-preview` 使用 RFC 5737 文档测试 IP（`198.51.100.x`）与合成数据实机渲染，不含任何真实个人信息。

<table>
  <tr>
    <td align="center" width="50%">
      <img src="docs/screenshots/01_win_light_ready.png" alt="Windows 明亮模式 · 9/9 就绪" />
      <br /><sub><b>明亮模式（默认）· 9/9 全绿就绪</b></sub>
    </td>
    <td align="center" width="50%">
      <img src="docs/screenshots/02_win_dark_ready.png" alt="Windows 黑夜模式 · 9/9 就绪" />
      <br /><sub><b>黑夜模式（Obsidian）· 9/9 全绿就绪</b></sub>
    </td>
  </tr>
  <tr>
    <td align="center" colspan="2">
      <img src="docs/screenshots/03_win_light_settings.png" width="76%" alt="Windows 设置面板" />
      <br /><sub><b>设置面板（经代理一键读取出口 IP + 多订阅白名单多选 + 防火墙开关）</b></sub>
    </td>
  </tr>
</table>

---

## 安装包与下载指引

### 方式一：直接下载预编译安装包（推荐 · 免 Go 环境）

前往 **[GitHub Releases 页面](https://github.com/QuantumCanvaX/claude-airlock/releases/tag/v0.0.5)** 按 CPU 架构直接下载：

| 文件 | 适用平台与架构 | 说明 |
| --- | --- | --- |
| **[`Claude-Airlock-0.0.2-Windows-x64-Setup.exe`](https://github.com/QuantumCanvaX/claude-airlock/releases/download/v0.0.5/Claude-Airlock-0.0.2-Windows-x64-Setup.exe)** | Windows 10/11 `x64`（Intel / AMD） | **NSIS 3 图形化一键安装向导**（无需管理员权限，自动创建桌面/开始菜单快捷方式与卸载入口） |
| **[`Claude-Airlock-0.0.2-Windows-x64-Portable.zip`](https://github.com/QuantumCanvaX/claude-airlock/releases/download/v0.0.5/Claude-Airlock-0.0.2-Windows-x64-Portable.zip)** | Windows 10/11 `x64`（Intel / AMD） | **纯绿色便携压缩包**（内置 `.portable` + `data\`，免安装、零写注册表、零写 AppData、删目录零残留） |
| **[`Claude-Airlock-0.0.2-Windows-arm64-Portable.zip`](https://github.com/QuantumCanvaX/claude-airlock/releases/download/v0.0.5/Claude-Airlock-0.0.2-Windows-arm64-Portable.zip)** | Windows 11 `arm64`（骁龙 / Surface） | **原生 ARM64 纯绿色便携压缩包**（同上，零注册表、零 AppData） |
| **[`SHA256SUMS.txt`](https://github.com/QuantumCanvaX/claude-airlock/releases/download/v0.0.5/SHA256SUMS.txt)** | 全部安装包 | SHA-256 完整性校验清单 |

### 方式二：从 Git 源码一键编译安装（需 Go 1.26+，零 C 编译器）

```powershell
git clone https://github.com/QuantumCanvaX/claude-airlock.git
cd claude-airlock
powershell -ExecutionPolicy Bypass -File .\install.ps1
```

> 详见完整安装文档：[docs/INSTALL-GUIDE.md](docs/INSTALL-GUIDE.md) · 如需与 macOS LuLu 一样在内核层封死 `127.0.0.1:7897` 回环绕过，请同时参考仓库根目录的 [Fort Firewall 配置指南](../docs/FORT-FIREWALL-RULES.md)。

---

## 配套文档与脚本索引

| 文档 / 脚本 | 用途 |
| --- | --- |
| **[docs/INSTALL-GUIDE.md](docs/INSTALL-GUIDE.md)** | **完整安装指引**（Setup.exe 向导、Portable 便携版、源码一键编译、SmartScreen 与 SHA-256 校验、卸载恢复） |
| **[docs/USER-GUIDE.md](docs/USER-GUIDE.md)** | **完整操作指引**（30 秒 2 步上手、双端锁定、多终端并发、01~09 逐项排障表、看门狗恢复、CLI 审计命令） |
| **[docs/WINDOWS-FIREWALL-RULES.md](docs/WINDOWS-FIREWALL-RULES.md)** | **Windows 防火墙（WFP）零直连完整规格手册**（反选范围拦截原理、3 组规则矩阵、边界与验收） |
| **[install.ps1](install.ps1)** | Windows 本机一键源码编译、全量隔离自测并安装脚本 |
| **[scripts/build.ps1](scripts/build.ps1)** | Windows 本机 Go 零 CGO 编译脚本 |
| **[scripts/package-release.sh](scripts/package-release.sh)** | macOS/Linux 一键交叉编译 `x64`/`arm64` + 打包 NSIS `Setup.exe` + Portable ZIP + `SHA256SUMS.txt` |
| **[scripts/setup-windows-firewall.ps1](scripts/setup-windows-firewall.ps1)** | Windows Defender 防火墙 `ClaudeAirlock-ZeroDirect` 规则一键部署 / 查询 / 移除脚本 |
| **[scripts/print-firewall-paths.ps1](scripts/print-firewall-paths.ps1)** | 只读扫描本机 Claude Desktop / Update.exe / CLI / Clash 路径诊断脚本 |
| **[scripts/clash-dns-override.js](scripts/clash-dns-override.js)** | Clash Verge Rev / Mihomo Party 防 DNS 泄露全局扩展脚本（Windows 适配版） |

---

## 与 macOS 原版架构能力逐项对照

| 安全模块 | macOS 版（SwiftUI） | Windows 版（Pure Go + WebView2） |
| --- | --- | --- |
| 原生 GUI 框架 | SwiftUI + AppKit | Edge WebView2（`go-webview2` 零 CGO，内嵌 `WebView2Loader.dll` + Edge `--app=` 自动降级） |
| 独占门禁端口 | `NWListener` (`127.0.0.1:17897`) + `forceCancel` | `net.ListenConfig` + **`SO_EXCLUSIVEADDRUSE`** + `SetLinger(0)` 瞬时 TCP RST |
| 进程树 containment | `SIGSTOP`/`SIGKILL` + `ps` 树递归 | **Windows Job Object**（`KILL_ON_JOB_CLOSE`）+ `NtSuspendProcess` + `TerminateJobObject` |
| 双端防误直连锁 | POSIX `chmod a-x`（需 App 管理授权） | **NTFS DACL `DENY FILE_EXECUTE`**（`advapi32.dll`，用户目录零管理员权限） |
| Clash 控制器通道 | Unix Domain Socket / Loopback TCP | **Windows Named Pipe（`\\.\pipe\verge-mihomo` / `mihomo-party`）** + Loopback TCP |
| 系统代理检测与监听 | `scutil --proxy` + `SCDynamicStore` | WinINet 注册表只读读取 + **`RegNotifyChangeKeyValue`** 内核通知 |
| 内核级出站防火墙 | LuLu 4.5+ Network Extension | **Windows Defender 防火墙（WFP）** 反选非回环 + `17897` 围栏规则组 |
| DNS 出口防泄露抽检 | `/usr/bin/dig` | **纯 Go RFC 1035 DNS TXT 客户端**（UDP/TCP，零外部工具依赖） |
| 私密配置落盘 | POSIX `0600` + `fsync` + `rename` | 当前用户独占 **Windows Protected DACL** + `Sync` + `MoveFileExW(WRITE_THROUGH)` |

---

## 源码目录结构

```text
windows/
├── cmd/claude-airlock/
│   ├── main.go                       # 严格 CLI 参数解析、沙箱测试客户端与 GUI 入口
│   ├── selftest.go                   # T2 (29项)~T6 全量隔离自测与只读审计套件
│   └── rsrc_windows_amd64.syso       # 嵌入的多分辨率 .ico 图标、PerMonitorV2 清单与版本信息
├── internal/
│   ├── ipmask/                       # 公网 IPv4/IPv6 自动掩码与 CIDR 校验
│   ├── config/                       # GuardConfig、多订阅白名单、旧版迁移与用户独占 ACL 原子写入
│   ├── logger/                       # 凭证/Token/公网 IP/用户目录全自动脱敏日志器
│   ├── runtime/                      # 三层网络策略隔离、端口释放租约与原子探针取消令牌
│   ├── winapi/                       # 纯 Win32 API（进程快照、Job Object、Named Pipe、WinINet、WFP、DWM 深色标题栏）
│   ├── lock/                         # Claude Desktop & CLI 自动发现与 NTFS DACL 双端锁
│   ├── firewall/                     # Windows 防火墙零直连规则健康评估与提权部署桥
│   ├── clash/                        # Clash Verge Rev / Mihomo Party / Nyanpasu 探测与 7 主机静态路由解析
│   ├── check/                        # 纯 Go RFC 1035 DNS 客户端、严格回环代理客户端与 9 重 Fail-Closed 检测引擎
│   ├── gate/                         # 127.0.0.1:17897 SO_EXCLUSIVEADDRUSE 门禁与两阶段 TCP RST 瞬时断流
│   ├── guard/                        # ProcessGuard 全状态机、多终端启动与五层实时看门狗
│   └── ui/                           # AppController RPC 桥、WebView2 原生窗口与 Edge 降级服务器
├── web/                              # 100% 内嵌 Aura Bento Liquid Glass 前端（HTML/CSS/JS/Icon）
├── resources/                        # 7 分辨率 AppIcon.ico、AppIconMark.png、app.manifest、app.rc
├── installer/claude-airlock.nsi      # NSIS 3.x Modern UI 2 Windows 安装包脚本
├── scripts/                          # 防火墙部署/诊断脚本、Clash DNS 覆写脚本、构建与打包脚本
├── docs/                             # 安装指引、操作指引、防火墙规格与 2x 展示截图
├── install.ps1                       # Windows 源码一键编译自测与安装脚本
└── VERSION / LICENSE / go.mod        # 版本号、协议与零 CGO Go 模块定义
```

---

## 隐私与安全声明

- **0 硬编码个人数据**：全部源码、脚本、安装包与截图均不含任何真实出口 IP、订阅 URL、Token 或用户名。
- **本机独占 ACL 存储与全链路脱敏**：配置与缓存仅保存在 `%LOCALAPPDATA%\ClaudeAirlock\`（当前用户独占 Protected DACL），界面与日志均自动脱敏凭证、查询串、订阅路径段、公网 IPv4/IPv6 与本机用户路径。
- **客观边界**：本工具用于降低网络出口错配、DNS 泄露与误直连风险，不构成任何官方账号防封承诺；请遵守服务商条款与当地法律法规。

## License

MIT License. See [LICENSE](LICENSE) for details.

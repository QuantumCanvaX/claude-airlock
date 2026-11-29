<div align="center">
  <img src="docs/screenshots/app_icon.png" width="128" height="128" alt="Claude Airlock Logo" />
  <h1>Claude Airlock</h1>
  <p><strong>A fail-closed macOS airlock &amp; proxy gatekeeper for Claude Desktop and Claude Code</strong></p>
  <p>macOS 原生 SwiftUI 双层防直连安全气闸（Claude 安全启动 · 本地独占门禁 · 五层实时看门狗）</p>
  <p>
    <img alt="Platform" src="https://img.shields.io/badge/macOS-13.0%2B%20(Apple%20Silicon%20%26%20Intel)-0C937E?style=flat-square" />
    <img alt="Swift" src="https://img.shields.io/badge/Swift-Native%20SwiftUI%20(Zero%20Deps)-2D6FE7?style=flat-square" />
    <img alt="License" src="https://img.shields.io/badge/License-MIT-0E9E6C?style=flat-square" />
  </p>
</div>

---

**Claude Airlock（Claude 安全启动）** 是一款零第三方依赖的 macOS 原生 SwiftUI 安全气闸工具，专为配合 **Clash（Clash Verge Rev / Mihomo Party）** 与 **LuLu 开源防火墙** 使用而设计：

- **启动前 9 重 Fail-Closed 门禁**：逐项校验代理核心、订阅地址精确匹配、系统代理/TUN、多源出口 IP、第三方 IP 声誉参考分、Clash DNS 出口防泄露、IPv6 收敛、固定节点路由与 LuLu 内核扩展；任一异常即拦截启动。
- **桌面端 + 终端 CLI 双端强制锁定**：自动锁定 `/Applications/Claude.app` 与 `~/.local/share/claude/versions/*` 全版本可执行位，彻底杜绝忘开代理时双击或终端敲 `claude` 误直连；仅在「安全打开」瞬间单入口无竞态解锁并立即回锁。
- **共享独占本地门禁 + 五层实时看门狗**：独占绑定 `127.0.0.1:17897` 支持桌面端与多个项目终端并发守护；通过 `SCDynamicStore`、`kqueue`（进程与订阅文件）、250ms 控制器快检与 15s 同链路探针实时护航，一旦节点漂移/代理断开/防火墙退出，微秒级 TCP RST 断流并冻结终止受管进程（**绝不关闭 Clash**）。
- **Aura Bento 液态玻璃双栏美学**：100% 原创液态玻璃双翼光盾 Logo，默认明亮（珠光冰瓷），右上角一键丝滑切换黑夜（深曜石），支持可配置完整订阅地址（默认密文 + 日志与界面全自动脱敏）。

---

## 界面预览（明亮默认 & 黑夜模式）

> 以下全部展示图均使用 RFC 5737 文档测试 IP（`198.51.100.x` / `203.0.113.x`）与合成数据生成，不含任何真实个人信息。

<table>
  <tr>
    <td align="center" width="50%">
      <img src="docs/screenshots/01_light_ready.png" alt="明亮模式（默认）· 9/9 就绪" />
      <br /><sub><b>明亮模式（默认）· 9/9 全绿就绪</b></sub>
    </td>
    <td align="center" width="50%">
      <img src="docs/screenshots/02_dark_ready.png" alt="黑夜模式 · 9/9 就绪" />
      <br /><sub><b>黑夜模式（Obsidian）· 9/9 全绿就绪</b></sub>
    </td>
  </tr>
  <tr>
    <td align="center" width="50%">
      <img src="docs/screenshots/03_light_running.png" alt="多会话并发守护中" />
      <br /><sub><b>多会话并发守护（桌面端 + 终端 · 安全关闭可见）</b></sub>
    </td>
    <td align="center" width="50%">
      <img src="docs/screenshots/04_dark_blocked.png" alt="异常拦截与终端目录" />
      <br /><sub><b>黑夜模式 · Fail-Closed 拦截与终端工作目录</b></sub>
    </td>
  </tr>
  <tr>
    <td align="center" width="50%">
      <img src="docs/screenshots/05_light_settings.png" alt="设置面板 · 明亮" />
      <br /><sub><b>设置面板（可配置订阅地址 URL + 液态翡翠开关）</b></sub>
    </td>
    <td align="center" width="50%">
      <img src="docs/screenshots/06_dark_settings.png" alt="设置面板 · 黑夜" />
      <br /><sub><b>黑夜设置面板（订阅地址默认密文保护）</b></sub>
    </td>
  </tr>
</table>

---

## 快速开始（直接从源码编译）

仅需 macOS（13.0+）和 Xcode Command Line Tools（`xcode-select --install`），无需安装 Xcode 或任何第三方包管理器：

```bash
git clone https://github.com/QuantumCanvaX/claude-airlock.git
cd claude-airlock

# 1. 编译原生 SwiftUI 应用并 ad-hoc 签名
chmod +x ./build.sh
./build.sh

# 2. 运行全量隔离自测套件（0 外网探测、0 线上写入、0 进程侵扰）
BIN="./build/Claude 安全启动.app/Contents/MacOS/claude-guard"
"$BIN" --self-test
"$BIN" --test-fast-watchdog
"$BIN" --test-gate-cutoff
"$BIN" --test-lifecycle

# 3. 安装到 ~/Applications 并启动
mkdir -p ~/Applications
rm -rf ~/Applications/"Claude 安全启动.app"
cp -R "./build/Claude 安全启动.app" ~/Applications/
open -a ~/Applications/"Claude 安全启动.app"
```

首次启动后：
1. 点击右上角 **⚙️ 设置（`⌘,`）**，填入你的期望出口 IPv4、国家代码、最低参考分，并点击 **「读取当前 Clash 订阅」**（或粘贴你的订阅地址 URL）后保存。
2. 如需启用 `/Applications/Claude.app` 原版锁定，按界面提示在 **`系统设置 → 隐私与安全性 → App 管理`** 中勾选「Claude 安全启动」（终端 CLI 锁位于用户目录，自动生效无需额外授权）。

---

## 配套文档与单文件 AI 复刻指南

| 文档 | 用途 |
| --- | --- |
| **[Claude-Airlock-Complete-Guide.md](Claude-Airlock-Complete-Guide.md)** | **单文件全栈总指南**（整合架构、原创 Logo Prompt、Design Tokens、防裁切尺寸表、Clash DNS 脚本、LuLu 规则与**一键发给 AI 从零复刻软件的完整提示词**） |
| **[docs/LULU-RULES.md](docs/LULU-RULES.md)** | **LuLu 4.5+ 内核防火墙完整配置手册**（6 组 11 条逐条照抄表 + 跨版本代码签名通杀说明） |
| **[scripts/clash-dns-override.js](scripts/clash-dns-override.js)** | Clash Verge Rev 防 DNS 泄露全局扩展脚本模板 |
| **[scripts/gen_icon.swift](scripts/gen_icon.swift)** | Apple HIG 原生连续曲率 Squircle `.icns` & `AppIconMark.png` 一键生成脚本 |

---

## 仓库目录结构

```text
.
├── README.md                               # 项目主页与快速上手
├── Claude-Airlock-Complete-Guide.md        # 单文件全栈复刻与设计总指南（可喂 AI 一键生成）
├── LICENSE                                 # MIT 开源协议
├── build.sh                                # 零依赖 swiftc 原生编译与签名脚本
├── Sources/                                # 9 个原生 Swift 6 源码模块
│   ├── Models.swift                        # 配置模型、三态路由、策略租约、原子许可与 IP 掩码
│   ├── Logger.swift                        # 正则脱敏与 0600 原子日志器
│   ├── ShellHelper.swift                   # 默认拒绝子进程调度与单调时钟非阻塞网络工具
│   ├── LocalGateProxy.swift                # 127.0.0.1:17897 独占本地门禁与两阶段瞬时断流
│   ├── ClashDetector.swift                 # Clash Verge / Mihomo Party 只读探测与保守路由解析
│   ├── CheckEngine.swift                   # 9 重 Fail-Closed 检测与出站门控评估器
│   ├── ProcessGuard.swift                  # 双端锁 ClaudeAppLock、五层看门狗与全状态机
│   ├── ContentView.swift                   # Aura Bento 亮/暗双主题主界面与三区设置面板
│   └── ClaudeGuardApp.swift                # 应用入口与 T2~T6 全量 CLI 隔离测试套件
├── Resources/                              # 原创液态玻璃光盾 AppIcon.icns & AppIconMark.png
├── scripts/                                # 图标打包脚本 & Clash 防 DNS 泄露扩展脚本
└── docs/
    ├── LULU-RULES.md                       # LuLu 6 组 11 条内核级防火墙规则照抄手册
    └── screenshots/                        # 100% 脱敏 2x Retina 展示截图
```

---

## 隐私与安全声明

- **0 硬编码个人数据**：本仓库所有源码、脚本、文档与截图均不包含任何真实出口 IP、订阅地址、Token 或用户名。
- **0600 原子落盘**：个人设置仅存储在本机 `~/Library/Application Support/claude-guard/config.json`（POSIX `O_CREAT | O_EXCL | O_NOFOLLOW` + `0600` + `fsync` + `rename`），订阅路径与公网 IP 在界面和 `~/Library/Logs/claude-guard.log` 中均自动脱敏。
- **客观边界**：本工具用于降低网络出口错配、DNS 泄露与误直连风险，**不构成任何官方账号防封承诺**；用户应遵守服务提供商的相关条款与当地法律法规。

## License

MIT License. See [LICENSE](LICENSE) for details.

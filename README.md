<div align="center">
  <img src="docs/screenshots/app_icon.png" width="128" height="128" alt="Claude Airlock Logo" />
  <h1>Claude Airlock</h1>
  <p><strong>A fail-closed macOS airlock &amp; proxy gatekeeper for Claude Desktop and Claude Code</strong></p>
  <p>macOS 原生 SwiftUI 双层防直连安全气闸（Claude 安全启动 · 本地独占门禁 · 五层实时看门狗）</p>
  <p>
    <img alt="Platform" src="https://img.shields.io/badge/macOS-13.0%2B%20(Apple%20Silicon%20%26%20Intel)-0C937E?style=flat-square" />
    <img alt="Swift" src="https://img.shields.io/badge/Swift-Native%20SwiftUI%20(Zero%20Deps)-2D6FE7?style=flat-square" />
    <img alt="Release" src="https://img.shields.io/badge/Release-v0.0.1-10B981?style=flat-square" />
    <img alt="Roadmap" src="https://img.shields.io/badge/Windows%20%26%20Linux-Planned-64748B?style=flat-square" />
    <img alt="License" src="https://img.shields.io/badge/License-MIT-0E9E6C?style=flat-square" />
  </p>
</div>

---

**Claude Airlock（Claude 安全启动）** 是一款零第三方依赖的 macOS 原生 SwiftUI 安全气闸工具，专为配合 **Clash（Clash Verge Rev / Mihomo Party）** 与 **LuLu 开源防火墙** 使用而设计：

- **启动前 9 重 Fail-Closed 门禁**：逐项校验代理核心、多订阅白名单精确匹配（支持多个主备/双线订阅）、系统代理/TUN、多源出口 IP、第三方 IP 声誉参考分、Clash DNS 出口防泄露、IPv6 收敛、固定节点路由与 LuLu 内核扩展；任一异常即拦截启动。
- **30 秒极速接入**：提供 `./install.sh` 一键编译、自测与安装；首次打开内建引导横幅，设置页支持**经代理安全门控一键读取当前出口 IP 与国家**，并直接可视化多选 Clash 已导入订阅。
- **桌面端 + 终端 CLI 双端强制锁定**：自动锁定 `/Applications/Claude.app` 与 `~/.local/share/claude/versions/*` 全版本可执行位，彻底杜绝忘开代理时双击或终端敲 `claude` 误直连；仅在「安全打开」瞬间单入口无竞态解锁并立即回锁。
- **共享独占本地门禁 + 五层实时看门狗**：独占绑定 `127.0.0.1:17897` 支持桌面端与多个项目终端并发守护；通过 `SCDynamicStore`、`kqueue`（进程与订阅文件）、250ms 控制器快检与 15s 同链路探针实时护航，一旦节点漂移/代理断开/防火墙退出，微秒级 TCP RST 断流并冻结终止受管进程（**绝不关闭 Clash**）。
- **Aura Bento 液态玻璃双栏美学**：100% 原创液态玻璃双翼光盾 Logo，默认明亮（珠光冰瓷），右上角一键丝滑切换黑夜（深曜石），订阅地址默认密文保护且日志/界面自动脱敏。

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
      <br /><sub><b>设置面板（一键读取代理出口 + 多订阅白名单可视化多选）</b></sub>
    </td>
    <td align="center" width="50%">
      <img src="docs/screenshots/06_dark_settings.png" alt="设置面板 · 黑夜" />
      <br /><sub><b>黑夜设置面板（支持多选 Clash 订阅与手动追加，默认密文保护）</b></sub>
    </td>
  </tr>
</table>

---

## 下载与安装（30 秒上手）

### 方式一：直接下载预编译安装包（推荐 · 免编译）

前往右侧 **[Releases 页面](https://github.com/QuantumCanvaX/claude-airlock/releases)**，按你的电脑系统与 CPU 架构下载对应安装包：

| 平台 | CPU 架构 | 安装包 | 状态 |
| --- | --- | --- | :---: |
| **macOS 13.0+** | **Apple Silicon**（M1 / M2 / M3 / M4） | [`Claude-Airlock-0.0.1-macOS-arm64.dmg`](https://github.com/QuantumCanvaX/claude-airlock/releases/tag/v0.0.1) | ✅ 已发布（`v0.0.1`） |
| **macOS 13.0+** | **Intel Mac**（`x86_64`） | [`Claude-Airlock-0.0.1-macOS-x86_64.dmg`](https://github.com/QuantumCanvaX/claude-airlock/releases/tag/v0.0.1) | ✅ 已发布（`v0.0.1`） |
| **Windows 10/11** | `x64` / `arm64` | — | 🚧 规划中（即将开放） |
| **Linux** | `x86_64` / `arm64` | — | 🚧 规划中（即将开放） |

> 💡 **如何确认我的 Mac 是哪种 CPU？** 点击左上角 ** → 关于本机**：显示「Apple M1/M2/M3/M4」选 **`arm64`**；显示「Intel」选 **`x86_64`**。

**macOS DMG 安装步骤：**
1. 双击下载的 `.dmg` 文件，将 **`Claude 安全启动.app`** 拖拽到 **`Applications`** 文件夹。
2. **首次打开防拦截提示**：本项目为免费开源应用，使用 ad-hoc 签名（未购置付费 Apple 开发者公证）。若首次打开时系统提示“无法验证开发者”或“已损坏”，在「终端」执行以下一行命令移除浏览器下载隔离属性即可正常打开：
   ```bash
   xattr -cr "/Applications/Claude 安全启动.app"
   ```
   *(所有安装包均附带 `SHA256SUMS.txt`，可在终端用 `shasum -a 256 -c SHA256SUMS.txt` 校验完整性。)*

---

### 方式二：从源码一键编译安装（零隔离提示）

### 前置环境

| 组件 | 是否必需 | 说明 |
| --- | :---: | --- |
| **macOS 13.0+** 与 **Xcode Command Line Tools** | 源码编译必需 | 兼容 Apple Silicon & Intel，无需安装完整 Xcode；如未安装先执行 `xcode-select --install`（使用 DMG 安装包无需安装此工具） |
| **Clash Verge Rev** 或 **Mihomo Party** | 必需 | 推荐开启全局模式（Global）并选定固定落地节点（启动器自动识别当前运行中的客户端） |
| **LuLu 4.5+** 内核级防火墙 | 推荐（可选） | 未安装时第 09 项自动默认关闭，不阻塞首次体验；安装后可在设置中开启，并用 `./scripts/print-lulu-paths.sh` 一键生成本机规则路径 |

```bash
git clone https://github.com/QuantumCanvaX/claude-airlock.git
cd claude-airlock
chmod +x ./install.sh
./install.sh
```

`install.sh` 会自动完成：**环境检查 → 零依赖 `swiftc` 编译与签名 → 运行全量隔离自测（0 外网探测 / 0 线上写入）→ 安全安装到 `~/Applications/Claude 安全启动.app` 并打开**（若检测到旧版本正在守护运行，会安全提醒而非强杀会话）。

<details>
<summary><b>分步手动编译与多架构打包（展开查看）</b></summary>

```bash
git clone https://github.com/QuantumCanvaX/claude-airlock.git
cd claude-airlock

# 1. 编译原生 SwiftUI 应用并 ad-hoc 签名（可选 --arch arm64 或 --arch x86_64）
chmod +x ./build.sh
./build.sh
codesign --verify --deep --strict "./build/Claude 安全启动.app"

# 2. 运行全量隔离自测套件（0 外网探测、0 线上写入、0 进程侵扰）
BIN="./build/Claude 安全启动.app/Contents/MacOS/claude-guard"
"$BIN" --self-test
"$BIN" --test-fast-watchdog
"$BIN" --test-gate-cutoff
"$BIN" --test-lifecycle

# 3. 打包 arm64 + x86_64 双架构 DMG 发布包（含 SHA256SUMS.txt）
./scripts/package-release.sh
```

</details>

### 首次打开 2 步完成配置

1. **自动填入出口 IP 与订阅白名单**：点击界面顶部引导横幅的 **「立即配置」**（或右上角 **⚙️ `⌘,`**）：
   - 在 **「出口与声誉校验」** 卡片点右上角 **「读取当前代理出口」**，安全经代理自动填入你的期望出口 IPv4 与国家代码（若处于直连或受限地区会自动拦截提醒）；
   - 在 **「订阅白名单（支持多选）」** 中勾选允许使用的一个或多个 Clash 订阅（或点 **「一键勾选当前」** / **「手动添加订阅地址」**），点击 **「保存并重新检测」**。
2. **授权桌面端锁定（可选）**：如需自动锁定 `/Applications/Claude.app` 防止忘开代理误双击，按界面提示在 **`系统设置 → 隐私与安全性 → App 管理`** 中勾选「Claude 安全启动」（终端 CLI 锁位于用户目录，自动生效无需额外授权）。

### 进阶加固（推荐，2 分钟完成）

- **Clash 防 DNS 泄露**：将 [`scripts/clash-dns-override.js`](scripts/clash-dns-override.js) 填入 Clash Verge Rev 全局扩展脚本，确保 DNS 监听 `127.0.0.1:53` 且 `respect-rules: true`。
- **LuLu 内核级零直连防火墙**：安装 LuLu（`brew install --cask lulu`）后，运行内置只读脚本一键打印适合你本机用户名与版本号的 6 组 11 条规则路径，直接复制粘贴进 LuLu 即可（详述见 [`docs/LULU-RULES.md`](docs/LULU-RULES.md)）：
  ```bash
  ./scripts/print-lulu-paths.sh
  ```

---

## 常见接入问题（FAQ）

<details>
<summary><b>Q1: 第 06 项「Clash DNS 出口抽检」提示未监听或归属受限地区怎么办？</b></summary>

将 [`scripts/clash-dns-override.js`](scripts/clash-dns-override.js) 配置为 Clash Verge Rev 的全局扩展脚本并重载配置，确保 `dns.listen: "127.0.0.1:53"`、`ipv6: false` 且 `respect-rules: true`。

</details>

<details>
<summary><b>Q2: 连手机热点时第 07 项提示存在公网 IPv6 怎么办？</b></summary>

手机热点常会下发运营商公网 IPv6，在终端执行以下命令将其收敛为仅本地链接（不影响 AirDrop 与正常上网）：
```bash
sudo networksetup -setv6LinkLocal "Wi-Fi"
# 如使用 iPhone USB 共享网络：
sudo networksetup -setv6LinkLocal "iPhone USB"
```

</details>

<details>
<summary><b>Q3: 升级到新版 Claude Airlock 会丢失我的个人配置吗？</b></summary>

不会。所有个人设置与白名单均独立保存在 `~/Library/Application Support/claude-guard/config.json`（`0600` 权限），旧版单订阅配置升级到 v2.4 会自动平滑迁移至多订阅白名单 `allowedProfiles`。更新时只需 `git pull && ./install.sh`。

</details>

---

## 配套文档与单文件 AI 复刻指南

| 文档 / 脚本 | 用途 |
| --- | --- |
| **[install.sh](install.sh)** | 一键检查环境、编译签名、隔离自测并安装到 `~/Applications` |
| **[scripts/package-release.sh](scripts/package-release.sh)** | 一键跨架构编译并打包 Apple Silicon (`arm64`) 与 Intel (`x86_64`) `.dmg` 安装包及 `SHA256SUMS.txt` |
| **[scripts/print-lulu-paths.sh](scripts/print-lulu-paths.sh)** | 只读探测本机用户名与 Claude/CLI 版本路径，一键打印可复制的 LuLu 6 组 11 条规则 |
| **[scripts/clash-dns-override.js](scripts/clash-dns-override.js)** | Clash Verge Rev 防 DNS 泄露全局扩展脚本模板 |
| **[docs/LULU-RULES.md](docs/LULU-RULES.md)** | **LuLu 4.5+ 内核防火墙完整配置手册**（6 组 11 条逐条照抄表 + 跨版本代码签名通杀说明） |
| **[Claude-Airlock-Complete-Guide.md](Claude-Airlock-Complete-Guide.md)** | **单文件全栈总指南**（整合架构、原创 Logo Prompt、Design Tokens、防裁切尺寸表、Clash DNS 脚本、LuLu 规则与**一键发给 AI 从零复刻软件的完整提示词**） |
| **[scripts/gen_icon.swift](scripts/gen_icon.swift)** | Apple HIG 原生连续曲率 Squircle `.icns` & `AppIconMark.png` 一键生成脚本 |

---

## 仓库目录结构

```text
.
├── README.md                               # 项目主页与 30 秒快速上手
├── Claude-Airlock-Complete-Guide.md        # 单文件全栈复刻与设计总指南（可喂 AI 一键生成）
├── LICENSE                                 # MIT 开源协议
├── VERSION                                 # 当前发布版本号（如 0.0.1）
├── install.sh                              # 一键环境检查、编译、隔离自测与安全安装脚本
├── build.sh                                # 零依赖 swiftc 原生多架构编译与签名脚本（支持 --arch arm64/x86_64）
├── Sources/                                # 9 个原生 Swift 6 源码模块
│   ├── Models.swift                        # 配置模型、多订阅白名单、三态路由、原子许可与 IP 掩码
│   ├── Logger.swift                        # 正则凭证脱敏 + 公网 IP 掩码 + ~ 路径折叠 0600 日志器
│   ├── ShellHelper.swift                   # 默认拒绝子进程调度与单调时钟非阻塞网络工具
│   ├── LocalGateProxy.swift                # 127.0.0.1:17897 独占本地门禁与两阶段瞬时断流
│   ├── ClashDetector.swift                 # Clash Verge / Mihomo Party 活跃进程优先只读探测
│   ├── CheckEngine.swift                   # 9 重 Fail-Closed 检测、路由门控与一键探测出口 IP
│   ├── ProcessGuard.swift                  # 双端锁 ClaudeAppLock、五层看门狗与全状态机
│   ├── ContentView.swift                   # Aura Bento 亮/暗双主题、首次引导与多订阅设置面板
│   └── ClaudeGuardApp.swift                # 应用入口与 T2~T6 全量 CLI 隔离测试套件
├── Resources/                              # 原创液态玻璃光盾 AppIcon.icns & AppIconMark.png
├── scripts/                                # LuLu 路径生成脚本、Clash DNS 覆写脚本与图标脚本
└── docs/
    ├── LULU-RULES.md                       # LuLu 6 组 11 条内核级防火墙规则照抄手册
    └── screenshots/                        # 100% 脱敏 2x Retina 展示截图
```

---

## 隐私与安全声明

- **0 硬编码个人数据**：本仓库所有源码、脚本、文档与截图均不包含任何真实出口 IP、订阅地址、Token、UID 或用户名。
- **全链路自动脱敏 + 0600 原子落盘**：个人设置仅存储在本机 `~/Library/Application Support/claude-guard/config.json`（POSIX `O_CREAT | O_EXCL | O_NOFOLLOW` + `0600` + `fsync` + `rename`）；界面与 `~/Library/Logs/claude-guard.log` 均自动脱敏 URL 认证/查询/订阅路径、Token/密钥、公网 IPv4/IPv6 地址与本机用户目录路径。
- **客观边界**：本工具用于降低网络出口错配、DNS 泄露与误直连风险，**不构成任何官方账号防封承诺**；用户应遵守服务提供商的相关条款与当地法律法规。

## License

MIT License. See [LICENSE](LICENSE) for details.

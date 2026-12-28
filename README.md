<div align="center">
  <img src="docs/screenshots/app_icon.png" width="128" height="128" alt="Claude Airlock Logo" />
  <h1>Claude Airlock</h1>
  <p><strong>A fail-closed macOS &amp; Windows airlock &amp; proxy gatekeeper for Claude Desktop and Claude Code</strong></p>
  <p>macOS（原生 SwiftUI）&amp; Windows（Pure Go + WebView2）双平台防直连安全气闸（Claude护盾 · 本地独占门禁 · 五层实时看门狗）</p>
  <p>
    <img alt="macOS" src="https://img.shields.io/badge/macOS-13.0%2B%20(Apple%20Silicon%20%26%20Intel)-0C937E?style=flat-square" />
    <img alt="Windows" src="https://img.shields.io/badge/Windows-10%2F11%20(x64%20%26%20ARM64)-2D6FE7?style=flat-square" />
    <img alt="Release" src="https://img.shields.io/badge/Release-v0.0.5%20(macOS%200.0.3%20%7C%20Win%200.0.2)-10B981?style=flat-square" />
    <img alt="Roadmap" src="https://img.shields.io/badge/Linux-Planned-64748B?style=flat-square" />
    <img alt="License" src="https://img.shields.io/badge/License-MIT-0E9E6C?style=flat-square" />
  </p>
</div>

---

**Claude Airlock（Claude护盾）** 是一款同时支持 **macOS（原生 SwiftUI，零第三方依赖）** 与 **Windows 10/11（Pure Go + Edge WebView2，详见 [`windows/`](windows/README.md)）** 的防直连安全气闸工具，专为配合 **Clash（Clash Verge Rev / Mihomo Party）** 与系统级防火墙（macOS **LuLu** / Windows **Defender WFP & Fort Firewall**）使用而设计：

- **启动前 9 重 Fail-Closed 门禁**：逐项校验代理核心、多订阅白名单精确匹配（支持多个主备/双线订阅）、系统代理/TUN、多源出口 IP、第三方 IP 声誉参考分、Clash DNS 出口防泄露、IPv6 收敛、固定节点路由与 **LuLu 防火墙底层配置+规则表实读校验（默认强制关闭 `Allow Localhost`，真锁死 `17897`）**；任一异常即拦截启动。
- **30 秒极速接入**：提供 `./install.sh` 一键编译、自测与安装（支持 `--install-shell-guard` 同步给 `~/.zshrc` 加防绕过护栏）；首次打开内建引导横幅，设置页支持**经代理安全门控一键读取当前出口 IP 与国家**，并直接可视化多选 Clash 已导入订阅。
- **桌面端 + `ShipIt` + 终端 CLI 全端强制锁定 & 常驻防脱管**：自动锁定 `/Applications/Claude.app`、`Squirrel ShipIt` 自动更新器与 `~/.local/share/claude/versions/*` 全版本可执行位；通过 `kqueue` 常驻监听 `versions` 目录，新安装版本自动补锁；**即使门禁空闲关闭也持续巡检，实时查杀 `ShipIt` 静默更新拉起的脱管桌面端或终端/IDE 直开的未受管 `claude` 进程**。
- **共享独占本地门禁 + 五层实时看门狗**：独占绑定 `127.0.0.1:17897` 支持桌面端与多个项目终端并发守护；通过 `SCDynamicStore`、`kqueue`（进程与订阅文件）、250ms 控制器+LuLu 偏好快检与 15s 同链路探针实时护航，一旦节点漂移/代理断开/LuLu 被禁用或放宽回环，微秒级 TCP RST 断流并冻结终止受管进程（**绝不关闭 Clash**）。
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

<details>
<summary><b>查看 Windows 10/11 版界面预览（明亮 / 黑夜 / 设置面板）</b></summary>
<br />
<table>
  <tr>
    <td align="center" width="50%">
      <img src="windows/docs/screenshots/01_win_light_ready.png" alt="Windows 明亮模式 · 9/9 就绪" />
      <br /><sub><b>Windows 明亮模式 · 9/9 全绿就绪</b></sub>
    </td>
    <td align="center" width="50%">
      <img src="windows/docs/screenshots/02_win_dark_ready.png" alt="Windows 黑夜模式 · 9/9 就绪" />
      <br /><sub><b>Windows 黑夜模式（Obsidian）· 9/9 就绪</b></sub>
    </td>
  </tr>
  <tr>
    <td align="center" colspan="2">
      <img src="windows/docs/screenshots/03_win_light_settings.png" width="76%" alt="Windows 设置面板" />
      <br /><sub><b>Windows 设置面板（一键读取代理出口 + 多订阅白名单 + 防火墙开关）</b></sub>
    </td>
  </tr>
</table>
</details>

---

## 下载与安装（30 秒上手）

### 方式一：直接下载预编译安装包（推荐 · 免编译）

前往右侧 **[Releases 页面](https://github.com/QuantumCanvaX/claude-airlock/releases)**，按你的电脑系统与 CPU 架构直接下载对应安装包：

| 平台 | CPU 架构 | 安装包 | 状态 |
| --- | --- | --- | :---: |
| **macOS 13.0+** | **Apple Silicon**（M1 / M2 / M3 / M4） | [`Claude-Airlock-0.0.3-macOS-arm64.dmg`](https://github.com/QuantumCanvaX/claude-airlock/releases/download/v0.0.5/Claude-Airlock-0.0.3-macOS-arm64.dmg) | ✅ 已发布（macOS `v0.0.3`） |
| **macOS 13.0+** | **Intel Mac**（`x86_64`） | [`Claude-Airlock-0.0.3-macOS-x86_64.dmg`](https://github.com/QuantumCanvaX/claude-airlock/releases/download/v0.0.5/Claude-Airlock-0.0.3-macOS-x86_64.dmg) | ✅ 已发布（macOS `v0.0.3`） |
| **Windows 10/11** | **x64**（Intel / AMD · 安装向导） | [`Claude-Airlock-0.0.2-Windows-x64-Setup.exe`](https://github.com/QuantumCanvaX/claude-airlock/releases/download/v0.0.5/Claude-Airlock-0.0.2-Windows-x64-Setup.exe) | ✅ 已发布（Win `v0.0.2`） |
| **Windows 10/11** | **x64**（Intel / AMD · 纯绿色便携版） | [`Claude-Airlock-0.0.2-Windows-x64-Portable.zip`](https://github.com/QuantumCanvaX/claude-airlock/releases/download/v0.0.5/Claude-Airlock-0.0.2-Windows-x64-Portable.zip) | ✅ 已发布（Win `v0.0.2`） |
| **Windows 11** | **ARM64**（骁龙 / Surface · 纯绿色便携版） | [`Claude-Airlock-0.0.2-Windows-arm64-Portable.zip`](https://github.com/QuantumCanvaX/claude-airlock/releases/download/v0.0.5/Claude-Airlock-0.0.2-Windows-arm64-Portable.zip) | ✅ 已发布（Win `v0.0.2`） |
| **Linux** | `x86_64` / `arm64` | — | 🚧 规划中（即将开放） |

> 💡 **如何确认我的电脑架构？**
> - **macOS**：点击左上角 ** → 关于本机**，显示「Apple M1/M2/M3/M4」选 **`arm64`**，显示「Intel」选 **`x86_64`**。
> - **Windows**：按 **`Win + I` → 系统 → 系统信息**，显示「基于 x64 的处理器」选 **`x64`**（绝大多数电脑），显示「基于 ARM 的处理器」选 **`arm64`**。

**macOS DMG 安装步骤：**
1. 双击下载的 `.dmg` 文件，将 **`Claude护盾.app`** 拖拽到 **`Applications`** 文件夹。
2. **首次打开防拦截提示**：本项目为免费开源应用，使用 ad-hoc 签名（未购置付费 Apple 开发者公证）。若首次打开时系统提示“无法验证开发者”或“已损坏”，在「终端」执行以下一行命令移除浏览器下载隔离属性即可正常打开：
   ```bash
   xattr -cr "/Applications/Claude护盾.app"
   ```
   *(所有安装包均附带 `SHA256SUMS.txt`，可在终端用 `shasum -a 256 -c SHA256SUMS.txt` 校验完整性。)*

**Windows 安装步骤（安装版 / 绿色版二选一）：**
1. **安装版**：双击 **`Claude-Airlock-0.0.2-Windows-x64-Setup.exe`** 按向导完成安装（当前用户级安装，无需管理员权限，自动创建桌面/开始菜单快捷方式）。
2. **纯绿色便携版**：将 **`Portable.zip`** 解压到任意可写目录（如 `D:\Tools\ClaudeAirlock\`，勿放入 `C:\Program Files`），直接双击 **`ClaudeAirlock.exe`** 即可运行（零写注册表、零写 AppData，数据全在 `.\data\`）。
3. **首次打开 SmartScreen 提示**：本项目未购买商业 EV 代码签名证书，若弹出“Windows 已保护你的电脑”，点击 **「更多信息」→「仍要运行」** 即可。详见 **[Windows 完整安装指引](windows/docs/INSTALL-GUIDE.md)** 与 **[Windows 完整操作指引](windows/docs/USER-GUIDE.md)**。

---

### 方式二：从源码一键编译安装（零隔离 / SmartScreen 提示）

#### Windows 10/11（PowerShell，需 Go 1.26+ / 无需 C 编译器）

```powershell
git clone https://github.com/QuantumCanvaX/claude-airlock.git
cd claude-airlock
powershell -ExecutionPolicy Bypass -File .\install.ps1
```

> 💡 如不想安装 Go 环境，直接用上方 **Releases 预编译安装包** 即可；国内网络如 `go` 拉依赖慢，可先执行 `go env -w GOPROXY=https://goproxy.cn,direct`。完整 Windows 模块说明见 [`windows/README.md`](windows/README.md)。

#### macOS 13.0+（Terminal，需 Xcode Command Line Tools）

| 组件 | 是否必需 | 说明 |
| --- | :---: | --- |
| **macOS 13.0+** 与 **Xcode Command Line Tools** | 源码编译必需 | 兼容 Apple Silicon & Intel，无需安装完整 Xcode；如未安装先执行 `xcode-select --install`（使用 DMG 安装包无需安装此工具） |
| **Clash Verge Rev** 或 **Mihomo Party** | 必需 | 推荐开启全局模式（Global）并选定固定落地节点（启动器自动识别当前运行中的客户端） |
| **LuLu 4.5+** 内核级防火墙 | 推荐（可选） | 未安装时第 09 项自动默认关闭，不阻塞首次体验；安装后可在设置中开启，并用 `./scripts/print-lulu-paths.sh` 一键生成本机规则路径 |

```bash
git clone https://github.com/QuantumCanvaX/claude-airlock.git
cd claude-airlock
chmod +x ./install.sh
# 一键编译、全量自测、安装到 ~/Applications，并顺手安装终端 claude 防裸连护栏：
./install.sh --install-shell-guard
```

`install.sh` 会自动完成：**环境检查 → 零依赖 `swiftc` 编译与签名 → 运行全量隔离自测（36 场景，0 外网探测 / 0 线上写入）→ 安全安装到 `~/Applications/Claude护盾.app` 并打开**（若检测到旧版本正在守护运行，会安全提醒而非强杀会话）。

<details>
<summary><b>分步手动编译与多架构打包（展开查看）</b></summary>

```bash
git clone https://github.com/QuantumCanvaX/claude-airlock.git
cd claude-airlock

# 1. 编译原生 SwiftUI 应用并 ad-hoc 签名（可选 --arch arm64 或 --arch x86_64）
chmod +x ./build.sh
./build.sh
codesign --verify --deep --strict "./build/Claude护盾.app"

# 2. 运行全量隔离自测套件（0 外网探测、0 线上写入、0 进程侵扰）
BIN="./build/Claude护盾.app/Contents/MacOS/claude-guard"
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
2. **授权桌面端锁定（可选）**：如需自动锁定 `/Applications/Claude.app` 防止忘开代理误双击，按界面提示在 **`系统设置 → 隐私与安全性 → App 管理`** 中勾选「Claude护盾」（终端 CLI 锁位于用户目录，自动生效无需额外授权）。

### 进阶加固（强烈推荐，2 分钟完成零绕过闭环）

- **1. LuLu 内核级零直连防火墙（必须关闭 `Allow Localhost`）**：安装 LuLu（`brew install --cask lulu`）后，运行内置只读脚本一键打印适合你本机用户名与版本号的 `[组 0]` + 6 组 11 条规则路径（详述见 [`docs/LULU-RULES.md`](docs/LULU-RULES.md)）：
  ```bash
  ./scripts/print-lulu-paths.sh
  ```
  - **关键两步**：先在 LuLu `Rules...` 给 `Claude护盾.app` 添加 `Allow 127.0.0.1:*`，再到 LuLu `设置 → 规则` **取消勾选「允许 localhost 流量 (Allow Localhost)」**。这样连 `127.0.0.1:7897` 都会在内核层被拒绝，Claude 只能走 `127.0.0.1:17897` 门禁。
- **2. 终端 Shell 护栏（防 `~/.zshrc` 裸 `7897` 绕过）**：如果你的 `~/.zshrc` 全局导出了 `HTTPS_PROXY=http://127.0.0.1:7897`，执行以下脚本自动给 `claude` 加上防直跑护栏（不影响 `git`/`curl`/`brew` 等其他终端工具）：
  ```bash
  ./scripts/install-shell-guard.sh
  ```
- **3. Clash 防 DNS 泄露**：将 [`scripts/clash-dns-override.js`](scripts/clash-dns-override.js) 填入 Clash Verge Rev 全局扩展脚本，确保 DNS 监听 `127.0.0.1:53` 且 `respect-rules: true`；如希望浏览器与系统全链路零本地 DNS 泄露，建议同时在 Clash 开启 **TUN 模式**。

---

## 实战避坑经验与常见接入问题（FAQ）

<details>
<summary><b>Q1: 为什么必须关闭 LuLu 的「允许 localhost 流量（Allow Localhost）」？</b></summary>

LuLu 开启 `Allow Localhost` 时会对所有 `127.0.0.1:*` 无条件放行，导致你给 Claude 配的 `Allow 127.0.0.1:17897 + Block *:*` **对 `127.0.0.1:7897` 完全失效**。一旦桌面端静默更新重启脱管、或者你在普通终端里直接敲 `claude`（且 `~/.zshrc` 配了 `7897`），Claude 就会在 `17897` 门禁已经关闭的情况下继续静默走 `7897` 联网，造成“以为在守护中、实际已脱管”的隐患。`v0.0.2` 起第 09 项与 250ms 快检默认实读 LuLu 配置强校验 `allowLocalHost == false`。

</details>

<details>
<summary><b>Q2: 为什么仅用 LuLu 拦截 ShipIt 联网拦不住 Claude.app 静默更新脱管？</b></summary>

实战中 `Claude.app` 主进程自己会经 `17897` 合法下载更新包到本地，再交给 `ShipIt` 在本机直接整包覆盖 `/Applications/Claude.app`（顺带重置 `chmod -x` 锁）并在原进程退出 3 秒后静默重启脱管实例——整个过程不需要 `ShipIt` 联网。`v0.0.2` 已通过 **三道防线彻底堵死**：① 对 `ShipIt` 同步施加 `chmod -x` 执行锁且瞬时启动桌面端时不解锁 `ShipIt`；② 启动器注入 `DISABLE_AUTOUPDATER=1`；③ 常驻后台守护在桌面端退出后立即高频复检，发现任何脱管 `Claude.app` / `ShipIt` / `claude` 进程立刻 `SIGSTOP + SIGKILL` 查杀并补锁。

</details>

<details>
<summary><b>Q3: 浏览器 OAuth 登录与系统默认 DNS、第三方 IP 评分有哪些容易忽略的盲区？</b></summary>

1. **浏览器 OAuth 盲区**：首次登录 Claude Code CLI（或 `/logout` 后重登）会唤起默认浏览器完成 OAuth 授权，浏览器不在 `17897` 门禁与 LuLu Claude 规则保护内，请务必确认浏览器走的是同一个纯净出口代理，并关闭非代理 WebRTC UDP。
2. **未开 TUN 时的系统默认 DNS**：仅开系统代理、关闭 Clash TUN 时，本机默认 DNS 仍是路由器/运营商 DNS；虽然 HTTP `CONNECT` 代理下域名由远端解析，但系统或浏览器任意直连 DNS 查询仍可能落到本地运营商。最稳妥的做法是在 Clash 开启 **TUN 模式**。
3. **第三方评分高 ≠ 真住宅家宽 IP**：部分机房/托管段（`hosting: true`，如常见 IDC 共享段）在第三方评分站也可能拿到 85–90 分；建议用 `ipinfo.io` / `ip-api.com` / RDAP 核对 rDNS 与 ASN，并尽量避免在多条中转订阅之间频繁切换导致上游 DNS ECS 网段跳变。

</details>

<details>
<summary><b>Q4: 第 06 项「Clash DNS 出口抽检」提示未监听或归属受限地区怎么办？</b></summary>

将 [`scripts/clash-dns-override.js`](scripts/clash-dns-override.js) 配置为 Clash Verge Rev 的全局扩展脚本并重载配置，确保 `dns.listen: "127.0.0.1:53"`、`ipv6: false` 且 `respect-rules: true`。

</details>

<details>
<summary><b>Q5: 连手机热点时第 07 项提示存在公网 IPv6 怎么办？</b></summary>

手机热点常会下发运营商公网 IPv6，在终端执行以下命令将其收敛为仅本地链接（不影响 AirDrop 与正常上网）：
```bash
sudo networksetup -setv6LinkLocal "Wi-Fi"
# 如使用 iPhone USB 共享网络：
sudo networksetup -setv6LinkLocal "iPhone USB"
```

</details>

<details>
<summary><b>Q6: 升级到新版 Claude Airlock 会丢失我的个人配置吗？重编后为什么提示重新授权 App 管理？</b></summary>

不会。所有个人设置与白名单均独立保存在 `~/Library/Application Support/claude-guard/config.json`（`0600` 权限）。因为本项目采用本机 ad-hoc 签名，升级替换 `.app` 后 macOS TCC 会将新二进制视作新签名，在 `系统设置 → 隐私与安全性 → App 管理` 中将「Claude护盾」先关再开一次即可恢复锁定桌面端与 `ShipIt` 的权限。

</details>

---

## 配套文档与单文件 AI 复刻指南

| 文档 / 脚本 | 用途 |
| --- | --- |
| **[install.sh](install.sh)** | macOS 一键检查环境、编译签名、隔离自测并安装到 `~/Applications` |
| **[install.ps1](install.ps1)** | Windows 根目录快捷安装入口（转发至 [`windows/install.ps1`](windows/install.ps1) 一键编译、自测并安装） |
| **[windows/README.md](windows/README.md)** | **Windows 10/11 原生版主页**（Pure Go + WebView2 架构、安装指引、操作指引与防火墙说明） |
| **[windows/docs/INSTALL-GUIDE.md](windows/docs/INSTALL-GUIDE.md)** | **Windows 完整安装指引**（Setup.exe 向导、绿色便携版、源码编译与彻底卸载） |
| **[windows/docs/USER-GUIDE.md](windows/docs/USER-GUIDE.md)** | **Windows 完整操作指引**（30 秒 2 步配置、NTFS 双端锁、01~09 逐项排障与五层看门狗） |
| **[scripts/package-release.sh](scripts/package-release.sh)** | 一键跨架构编译并打包 Apple Silicon (`arm64`) 与 Intel (`x86_64`) `.dmg` 安装包及 `SHA256SUMS.txt` |
| **[scripts/print-lulu-paths.sh](scripts/print-lulu-paths.sh)** | 只读探测本机用户名、`Claude护盾.app` 安装路径与 Claude/CLI 版本，一键打印 `[组 0]` + 6 组 11 条 LuLu 严格规则 |
| **[scripts/install-shell-guard.sh](scripts/install-shell-guard.sh)** | 幂等给 `~/.zshrc` 注入 `claude()` 防裸连 7897 拦截护栏（支持 `--dry-run` / `--uninstall`，不影响其他 CLI 工具代理） |
| **[scripts/clash-dns-override.js](scripts/clash-dns-override.js)** | Clash Verge Rev 防 DNS 泄露全局扩展脚本模板 |
| **[configs/](configs/README.md)** | **跨平台脱敏配置包**：macOS / Windows `config.example.json`、LuLu 脱敏 JSON 导出、Windows 诊断/防火墙脚本与 Clash 进阶单组脚本 |
| **[docs/LULU-RULES.md](docs/LULU-RULES.md)** | **macOS LuLu 4.5+ 内核防火墙完整配置手册**（6 组 11 条逐条照抄表 + 跨版本代码签名通杀说明） |
| **[docs/FORT-FIREWALL-RULES.md](docs/FORT-FIREWALL-RULES.md)** | **Windows Fort Firewall 零直连与严格回环配置指南**（macOS LuLu 1:1 对照 + 3 步验收 + AI 配置提示词） |
| **[docs/WINDOWS-FIREWALL-RULES.md](docs/WINDOWS-FIREWALL-RULES.md)** | **Windows Defender 防火墙（WFP）外网零直连规格**（含本地回环限制说明与 PowerShell 脚本用法） |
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
├── install.sh                              # macOS 一键环境检查、编译、隔离自测与安全安装脚本
├── install.ps1                             # Windows 根目录一键源码编译安装入口（调用 windows/install.ps1）
├── build.sh                                # macOS 零依赖 swiftc 原生多架构编译与签名脚本（支持 --arch arm64/x86_64）
├── Sources/                                # macOS 版 9 个原生 Swift 6 源码模块
│   ├── Models.swift                        # 配置模型、多订阅白名单、三态路由、原子许可与 IP 掩码
│   ├── Logger.swift                        # 正则凭证脱敏 + 公网 IP 掩码 + ~ 路径折叠 0600 日志器
│   ├── ShellHelper.swift                   # 默认拒绝子进程调度与单调时钟非阻塞网络工具
│   ├── LocalGateProxy.swift                # 127.0.0.1:17897 独占本地门禁与两阶段瞬时断流
│   ├── ClashDetector.swift                 # Clash Verge / Mihomo Party 活跃进程优先只读探测
│   ├── CheckEngine.swift                   # 9 重 Fail-Closed 检测、路由门控与一键探测出口 IP
│   ├── ProcessGuard.swift                  # 双端锁 ClaudeAppLock、五层看门狗与全状态机
│   ├── ContentView.swift                   # Aura Bento 亮/暗双主题、首次引导与多订阅设置面板
│   └── ClaudeGuardApp.swift                # 应用入口与 T2~T6 全量 CLI 隔离测试套件
├── windows/                                # Windows 10/11 原生版（Pure Go + WebView2，CGO=0）
│   ├── README.md                           # Windows 版说明与架构对照
│   ├── go.mod / go.sum / VERSION           # Go 模块定义与 Windows 版版本号
│   ├── install.ps1                         # Windows 本机一键源码编译、隔离自测与安装脚本
│   ├── cmd/claude-airlock/                 # GUI 入口、CLI 参数、全量自测与 .syso 图标清单资源
│   ├── internal/                           # 12 个核心模块（Win32/JobObject/NTFS 锁/WFP/RFC1035 DNS/独占门禁/看门狗/UI）
│   ├── web/                                # 内嵌 Aura Bento 液态玻璃前端界面
│   ├── installer/claude-airlock.nsi        # NSIS 3.x Modern UI 2 Windows 安装包脚本
│   ├── scripts/                            # Windows 构建、交叉打包、防火墙部署与 Clash DNS 脚本
│   └── docs/                               # Windows 安装指引、操作指引、防火墙规格与 2x 截图
├── Resources/                              # 原创液态玻璃光盾 AppIcon.icns & AppIconMark.png
├── scripts/                                # LuLu 路径生成脚本、Shell 护栏、Clash DNS 覆写脚本与图标脚本
├── configs/                                # 100% 脱敏跨平台配置包（macOS / Windows / Clash）
│   ├── README.md                           # 跨平台配置总索引与使用说明
│   ├── macos/                              # config.example.json & lulu-claude-rules-export.json
│   ├── windows/                            # config.example.json、路径诊断与 Defender 防火墙脚本
│   └── clash/                              # 进阶版单一「节点选择」+ 防 DNS 泄露全局扩展脚本
└── docs/
    ├── LULU-RULES.md                       # macOS LuLu 6 组 11 条内核级防火墙规则照抄手册
    ├── FORT-FIREWALL-RULES.md              # Windows Fort Firewall 1:1 对照配置指南（含 AI 提示词）
    ├── WINDOWS-FIREWALL-RULES.md           # Windows Defender (WFP) 外网零直连配置规格
    └── screenshots/                        # 100% 脱敏 2x Retina 展示截图
```

---

## 隐私与安全声明

- **0 硬编码个人数据**：本仓库所有源码、脚本、文档与截图均不包含任何真实出口 IP、订阅地址、Token、UID 或用户名。
- **全链路自动脱敏 + 0600 原子落盘**：个人设置仅存储在本机 `~/Library/Application Support/claude-guard/config.json`（POSIX `O_CREAT | O_EXCL | O_NOFOLLOW` + `0600` + `fsync` + `rename`）；界面与 `~/Library/Logs/claude-guard.log` 均自动脱敏 URL 认证/查询/订阅路径、Token/密钥、公网 IPv4/IPv6 地址与本机用户目录路径。
- **客观边界**：本工具用于降低网络出口错配、DNS 泄露与误直连风险，**不构成任何官方账号防封承诺**；用户应遵守服务提供商的相关条款与当地法律法规。

## License

MIT License. See [LICENSE](LICENSE) for details.

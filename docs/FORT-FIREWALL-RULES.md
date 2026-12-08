# Windows Fort Firewall 零直连与严格回环配置指南（macOS LuLu 1:1 对照）

> **说明**：本指南基于 macOS **LuLu 4.5+** 实机在用配置脱敏导出（已剔除个人用户名与所有无关软件规则），供 Windows 10/11 用户在开源 WFP 内核防火墙 **Fort Firewall**（`https://github.com/tnodir/fort`）中 **1:1 复刻同等零直连 + 严格回环隔离能力**。  
> 配套结构化脱敏 JSON 导出见：[`configs/macos/lulu-claude-rules-export.json`](../configs/macos/lulu-claude-rules-export.json)（供对照/脚本读取，不可直接导入 Fort Firewall）。

---

## 核心安全目标（一句话）

在操作系统内核层强制约束 **所有 Claude 进程**：
- **唯一允许出口**：`TCP 127.0.0.1:17897`（**Claude护盾 / Claude Airlock** 的本地独占代理门禁）
- **全部拦截**：
  1. 一切公网/局域网直连（IPv4 & IPv6 `*:*`）
  2. 一切绕过门禁偷连本地代理的行为（例如直连 Clash **`127.0.0.1:7897`** 或 **`[::1]:7897`**）
  3. 静默自动更新器（macOS `ShipIt` / Windows `Update.exe`）——**只封不放**

> **为什么推荐 Fort Firewall 而不是只用 Windows 自带防火墙？**  
> Windows Defender 防火墙（`New-NetFirewallRule`）能可靠封死外网直连，但对 Win32 进程间的本地回环（`127.0.0.1` / `::1`）常规规则经常被绕过，且不支持 `*` 路径通配符。Fort Firewall 直接基于底层 WFP 驱动，支持开启回环过滤与 `*` 跨版本通配符，体验最接近 macOS LuLu。

> 默认端口约定（若你的 Clash 端口不同请自行替换）：
> - `Claude护盾` 独占门禁端口：**`127.0.0.1:17897`**
> - `Clash` 代理端口：**`127.0.0.1:7897`**
> - `Clash` DNS 端口：**`127.0.0.1:53`**

---

## 一、macOS LuLu 实机导出配置（已脱敏）

### 1. 全局偏好设置（`preferences.plist`）

| LuLu 设置项 | 实机值 | 作用说明 |
| --- | :---: | --- |
| `disabled`（禁用防火墙） | `false` | 防火墙启用 |
| `passiveMode`（被动模式） | `false` | 必须关闭，否则不实际拦截 |
| `blockMode`（静默全拦） | `false` | 未知程序弹窗询问 |
| **`allowLocalHost`（允许 localhost）** | **`false`** | **最关键开关！** 关闭后连 `127.0.0.1` 回环也按端口拦截，封死 Claude 偷连 `7897` |
| `allowApple`（放行系统程序） | `true` | 减少系统组件弹窗 |
| `allowDNS`（放行 DNS） | `true` | DNS 防泄露由 Clash DNS + TUN 保障 |
| `allowInstalled`（放行已装程序） | `true` | 仅首次减少干扰；**Claude 必须删除宽泛 `Allow *:*` 改为下方精确规则** |

### 2. LuLu 规则矩阵（共 3 组前置放行 + 6 组 11 条 Claude 规则）

| 组别 | 目标对象（macOS 实机 Key / 路径） | 匹配方式 | 放行规则 | 拦截规则 |
| :---: | --- | :---: | --- | --- |
| **G0-A** | `<HOME>/Applications/Claude护盾.app` (`local.claude-guard.app`) | 路径/签名 | `Allow 127.0.0.1:*` *(最小权限推荐)* | — |
| **G0-B** | `/Applications/Clash Verge.app` | 代码签名 | `Allow *:*` | — |
| **G0-C** | `verge-mihomo`（Clash 代理核心与服务核心） | 代码签名 | `Allow *:*` | — |
| **G1** | `com.anthropic.claudefordesktop` (`/Applications/Claude.app`) | 代码签名 | `Allow 127.0.0.1:17897` | `Block *:*` |
| **G2** | `com.anthropic.claudefordesktop.helper` (`Claude Helper.app`) | 代码签名 | `Allow 127.0.0.1:17897` | `Block *:*` |
| **G3** | `ShipIt` (`Squirrel.framework/.../ShipIt`) | 代码签名 | **无（严禁放行）** | `Block *:*` |
| **G4** | `com.anthropic.claude-code` (`versions/<版本号>`) | 代码签名 *(跨版本通杀)* | `Allow 127.0.0.1:17897` | `Block *:*` |
| **G5** | `<HOME>/.local/share/claude/versions` | 目录级兜底 | `Allow 127.0.0.1:17897` | `Block *:*` |
| **G6** | `<HOME>/Library/Application Support/Claude/claude-code` | 目录级兜底 | `Allow 127.0.0.1:17897` | `Block *:*` |

---

## 二、Windows Fort Firewall 手把手配置步骤

> 下载官方开源版：**Fort Firewall**（`https://github.com/tnodir/fort/releases`）。  
> 如电脑装有 360 / 火绒 / 卡巴斯基等第三方防火墙，建议避免多套网络过滤驱动叠加冲突。

### 第 1 步：开启本地回环过滤（对应 LuLu `allowLocalHost = false`）

Fort Firewall 默认**不过滤**局域网与本机回环流量（`127.0.0.1` / `[::1]`），**必须先开启**，否则 Claude 仍能绕过 `17897` 直连 Clash `7897`：

1. 打开 Fort Firewall → **`Options`（选项）→ `IP Addresses`（IP 地址）**。
2. 勾选 **`Filter Local Network`（过滤本地网络）** 与 **`Filter Local Addresses`（过滤本地/回环地址，覆盖 `127.0.0.0/8`、`::1`）**（具体文案随版本略有差异，中文界面在「选项 → IP 地址 / 局域网」内）。
3. **过滤模式（Filter Mode）**：先选 **`Auto-Learn` / `Ignore`** 或 **`Ask to Connect`（询问连接）**，确保日常浏览器/聊天工具/Clash 不被误断后再收紧；核心是对 **Claude 系列程序** 绑定下方的严格规则。

> ⚠️ **开启回环过滤提醒**：开启后若本机其他开发工具（浏览器、IDE、Docker、本地数据库、Clash 等）访问 `127.0.0.1` 弹窗或不通，按需给对应程序放行 `Allow` 即可。

---

### 第 2 步：在 `Rules`（规则）窗口创建 2 条可复用的应用规则（App Rules）

打开 Fort Firewall 菜单 **`Rules`（规则）→ `App Rules`（应用规则）→ 右键 Add（添加）**：

#### 规则 1：`Claude-Only-17897`（给所有 Claude 进程复用）
- **Name（名称）**：`Claude-Only-17897`
- **Action（动作）**：**`Allow`（允许）**
- **Enabled（启用）**：✅ 勾选
- **Terminating Rule（终止规则 / 其余流量动作）**：**`Block`（阻止）**  
  *(含义：命中下方 `127.0.0.1:17897` 的连接放行，**其余一切 IP / 端口 / IPv6 `[::1]` 全部阻止**)*
- **Rule Text（规则表达式）**：
  ```text
  ip(127.0.0.1):port(17897):proto(TCP):dir(out)
  ```
  > 💡 若你使用的 Fort Firewall 版本语法提示报错，可参考官方 Wiki `https://github.com/tnodir/fort/wiki/Rules`，并务必通过下方「三、3 步必做实测验收」验证 `7897` 与公网均显示 **`Blocked`**。

#### 规则 2：`Guardian-Localhost-Only`（给 `Claude护盾` 主程序使用）
- **Name（名称）**：`Guardian-Localhost-Only`
- **Action（动作）**：**`Allow`（允许）**
- **Terminating Rule（终止规则）**：**`Block`（阻止）**
- **Rule Text（规则表达式）**：
  ```text
  ip(127.0.0.1):dir(out)
  ip(::1):dir(out)
  ```
  *(含义：`Claude护盾` 只允许访问本机回环 `127.0.0.1` / `::1` 去连 Clash `7897`、Clash API 和 `53` DNS，自身也绝不直接发公网包。)*

---

### 第 3 步：在 `Programs`（程序）窗口添加路径并绑定规则

> 先把下面路径里的 **`<你的用户名>`** 换成 Windows 实际用户名（也可在 PowerShell 中先运行 [`configs/windows/print-firewall-paths.ps1`](../configs/windows/print-firewall-paths.ps1) 只读扫描本机真实路径）。

| 对照 macOS 组 | Windows 程序路径（支持 `*` 通配符） | 动作 / 绑定规则 | 说明 |
| :---: | --- | --- | --- |
| **G0-A** | `<安装目录>\ClaudeAirlock.exe` | **Allow** + 绑定 `Guardian-Localhost-Only` | Claude护盾主程序 |
| **G0-B** | `C:\Program Files\Clash Verge\clash-verge.exe` | **Allow**（全部放行） | Clash 客户端（如用 Mihomo Party / FlClash 请替换） |
| **G0-C** | `C:\Program Files\Clash Verge\verge-mihomo*.exe` | **Allow**（全部放行） | Clash / Mihomo 代理核心 |
| **G0-C** | `C:\Program Files\Clash Verge\resources\clash-verge-service.exe` | **Allow**（全部放行） | 服务模式 / TUN 守护进程（若开启服务模式） |
| **G1** | `C:\Users\<你的用户名>\AppData\Local\AnthropicClaude\Claude.exe` | **Allow** + 绑定 **`Claude-Only-17897`** | Squirrel 桌面端入口 |
| **G1 / G2** | `C:\Users\<你的用户名>\AppData\Local\AnthropicClaude\app-*\*.exe` | **Allow** + 绑定 **`Claude-Only-17897`** | 跨版本匹配桌面端主进程及同目录子进程 |
| **G1（备选）** | `C:\Users\<你的用户名>\AppData\Local\Programs\Claude\Claude.exe` | **Allow** + 绑定 **`Claude-Only-17897`** | 若桌面端装在此目录 |
| **G3** | `C:\Users\<你的用户名>\AppData\Local\AnthropicClaude\Update.exe` | **Block（纯阻止，不绑放行规则）** | **严禁放行！** 封死静默自动更新器 |
| **G3（备选）** | `C:\Users\<你的用户名>\AppData\Local\AnthropicClaude\app-*\Squirrel.exe` | **Block（纯阻止）** | 若存在独立 Squirrel 更新器 |
| **G4** | `C:\Users\<你的用户名>\.local\bin\claude.exe` | **Allow** + 绑定 **`Claude-Only-17897`** | Claude Code CLI 入口 |
| **G5** | `C:\Users\<你的用户名>\.local\share\claude\versions\*\claude.exe` | **Allow** + 绑定 **`Claude-Only-17897`** | CLI 多版本目录（如为单层 `.exe` 再加一条 `versions\*.exe`） |
| **G6** | `C:\Users\<你的用户名>\AppData\Roaming\Claude\claude-code\*\claude.exe` | **Allow** + 绑定 **`Claude-Only-17897`** | 桌面端内嵌 CLI（如有深层子目录按实际层级加 `\*`） |
| **G4（IDE 扩展）** | `C:\Users\<你的用户名>\.vscode\extensions\anthropic.claude-code-*\resources\native-binary\claude.exe` | **Allow** + 绑定 **`Claude-Only-17897`** | VS Code Claude 扩展内置二进制 |
| **G4（IDE 扩展）** | `C:\Users\<你的用户名>\.cursor\extensions\anthropic.claude-code-*\resources\native-binary\claude.exe` | **Allow** + 绑定 **`Claude-Only-17897`** | Cursor 扩展（若使用） |
| **G4（IDE 扩展）** | `C:\Users\<你的用户名>\.antigravity\extensions\anthropic.claude-code-*\resources\native-binary\claude.exe` | **Allow** + 绑定 **`Claude-Only-17897`** | Antigravity 扩展（若使用） |

> 💡 **注意旧规则清理与安装方式**：
> 1. **删除** Fort Firewall 之前自动给 `Claude.exe` / `claude.exe` 生成的任何宽泛 `Allow` 记录。
> 2. 确保 **`Update.exe` 的纯 Block 规则**不会被任何宽泛 Allow 规则覆盖。
> 3. 如果你的 `claude` 是通过 `npm install -g @anthropic-ai/claude-code` 安装的，真正联网的是 **`node.exe`**，无法直接封死全局 `node.exe`；**强烈建议改用 Anthropic 官方原生 `claude.exe` 安装包**。

---

## 三、3 步必做实测验收（配完一定要测！）

打开 Fort Firewall 的 **`Connections` / `Blocked Connections`（连接日志）** 实时观察：

1. **测试 1：关闭门禁，验证能否偷连 Clash `7897`（最关键！）**
   - 保持 **Clash 运行**（`127.0.0.1:7897` 在线），**退出 Claude护盾**（`127.0.0.1:17897` 关闭）。
   - 在 PowerShell 临时指定 `$env:HTTPS_PROXY="http://127.0.0.1:7897"`，运行 `claude`（或直接打开 `Claude.exe`）。
   - ✅ **预期**：**必须联网失败**，且 Fort Firewall 日志中出现 `claude.exe` → `127.0.0.1:7897` **`BLOCKED`**。
   - ❌ **如果居然连上了**：说明第 1 步的 **`Filter Local Network / Filter Local Addresses`** 未生效，或 `Terminating Rule: Block` 未勾选。

2. **测试 2：关闭门禁且清空代理，验证外网直连是否被封**
   - 清空 `HTTP_PROXY` / `HTTPS_PROXY`，关闭 Clash 系统代理，尝试运行 `claude`。
   - ✅ **预期**：立刻被拦截，日志出现 `claude.exe` → 公网 IP:443 **`BLOCKED`**。

3. **测试 3：通过 Claude护盾正常启动，验证 `17897` 畅通**
   - 打开 **Claude护盾（`ClaudeAirlock.exe`）** → 等待检测全绿 → 点击 **「安全打开」**。
   - ✅ **预期**：桌面端与 Claude Code 终端都能经 `127.0.0.1:17897` 正常对话；同时 `ClaudeAirlock.exe` 本身只看到连往 `127.0.0.1:7897` / `53` / Clash 控制器端口的流量。

---

## 四、Windows 额外必做 4 件事（配合防火墙形成闭环）

1. **别装 Microsoft Store（MSIX）版 Claude 桌面端**：商店版位于受保护的 `WindowsApps` 目录，无法加 NTFS 拒绝执行锁，请用官网 `.exe` 安装版。
2. **Clash 开启 TUN 模式 + DNS 覆写脚本**：使用 `Clash Verge Rev` 或 `Mihomo Party`，加载 [`scripts/clash-dns-override.js`](../scripts/clash-dns-override.js)（极简版）或 [`configs/clash/clash-single-group-override.js`](../configs/clash/clash-single-group-override.js)（进阶单组版）并开启 **TUN 模式**。
3. **关闭网卡 IPv6 & 浏览器安全 DNS（DoH）**：在 Windows 网络适配器属性取消勾选 `Internet 协议版本 6 (TCP/IPv6)`，防止双栈直连泄露。
4. **WSL2 边界**：WSL2 里的 Linux `claude` 进程不命中宿主 `.exe` 路径规则；如需防泄露建议统一在 Windows 原生终端运行 `claude.exe`，并在 PowerShell `$PROFILE` 里加上环境变量护栏。

---

## 五、一键发给 AI 助手的配置提示词（附本文件与 JSON 一起发送）

将本文件与 [`configs/macos/lulu-claude-rules-export.json`](../configs/macos/lulu-claude-rules-export.json) 一起拖进 AI 助手，复制以下提示词即可：

```text
请严格阅读我附上的《FORT-FIREWALL-RULES.md》和 `lulu-claude-rules-export.json`，帮我在当前这台 Windows 电脑上，使用开源内核防火墙 Fort Firewall 1:1 复刻 macOS LuLu 的严格防直连与本地回环隔离策略（仅允许 Claude 走 127.0.0.1:17897 门禁，封死一切外网直连、封死绕过门禁直连 Clash 代理端口 127.0.0.1:7897 / [::1]:7897，并彻底封死更新器）。

请按以下 5 步执行，不要跳过验收，也不要擅自断开我当前正常上网或删除无关软件规则：

1. 【只读探测本机环境】
   - 检查是否已安装 Fort Firewall、Clash 客户端类型及实际代理端口（默认 7897）、DNS 端口与 TUN 模式状态。
   - 检查是否装有 360 / 火绒 / 卡巴斯基等可能冲突的第三方防火墙。
   - 扫描并列出本机所有实际的 Claude 相关可执行文件路径（Claude 桌面端并确认是否 MSIX 版、Update.exe/Squirrel.exe、原生 claude.exe 及是否 npm node 版、桌面内嵌 claude-code、VS Code/Cursor/Antigravity 扩展内置 claude.exe、ClaudeAirlock.exe、Clash 主程序/mihomo 核心/服务 exe）。
   - 检查本机网卡 IPv6 状态及是否使用 WSL2 运行 Claude。

2. 【生成本机精确配置清单】
   - 将 `lulu-claude-rules-export.json` 中的 G0~G6 规则替换成我这台电脑的真实路径与 `*` 通配符路径，核对无误后再让我操作。
   - 如我本机 Fort Firewall 版本与文档中 `Rule Text` 表达式语法有差异，请结合我实际版本给出通过语法校验的精确表达式。

3. 【指导我完成 Fort Firewall 配置】
   - 逐步给出菜单级点击步骤：开启 Filter Local Network / Filter Local Addresses → 新建 `Claude-Only-17897` 与 `Guardian-Localhost-Only` 两条 App Rules → 清理 Claude 旧宽泛 Allow 规则并按 G0~G6 绑定（Update.exe 必须纯 Block）→ 提前放行 Clash 核心、ClaudeAirlock.exe 及常用本地开发工具。

4. 【3 项必做实测验收】
   - 带我逐项实测并在 Fort Firewall 日志中确认：
     · 测试 1（最关键）：关闭 Claude护盾（17897 不监听）、保持 Clash 运行（7897 在线），强制 HTTPS_PROXY=http://127.0.0.1:7897 触发 Claude 联网 → 必须失败且日志显示 127.0.0.1:7897 BLOCKED；
     · 测试 2：清空代理环境变量触发 Claude 联网 → 必须失败且日志显示公网直连 BLOCKED；
     · 测试 3：通过 Claude护盾正常启动 → 桌面端与终端均能经 127.0.0.1:17897 正常对话。

5. 【输出补充加固建议】
   - 如发现未开启 Clash TUN / DNS 防泄露、网卡未关 IPv6、PowerShell `$PROFILE` 缺少防裸连 7897 拦截函数，请给出对应命令或脚本，等我确认后再执行。
```

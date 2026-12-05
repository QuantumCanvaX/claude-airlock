# LuLu 4.5+ 防火墙 — Claude 零直连完整配置规格

> 配合 **「Claude 安全启动（AEGIS GATE）」** 构成双层防线：启动器负责**启动前 9 项校验 + `127.0.0.1:17897` 本地门禁 + 毫秒级异常断流**，LuLu（macOS Network Extension 内核级出站防火墙）负责**在系统底层封死一切绕过门禁的外部直连（`*:*`）与静默更新偷跑**。

---

## 一、安装与系统扩展前置规格

| 检查项 | 要求规格 | 说明 |
| --- | --- | --- |
| **软件版本** | LuLu `4.5+`（推荐最新版，如 `4.5.7`） | 安装路径：`/Applications/LuLu.app`（`brew install --cask lulu`） |
| **系统扩展状态** | `com.objective-see.lulu.extension` 必须为 **`activated enabled`** | 在 `系统设置 → 通用 → 登录项与扩展 → 网络扩展` 中启用，可用 `systemextensionsctl list` 核验 |
| **主程序运行状态** | `LuLu.app` 必须保持在线（菜单栏图标可见） | 启动器第 09 项检测及后台 `kqueue` 会同时监控扩展 PID 与主程序 PID |
| **防火墙总开关** | `disabled = false`（未勾选「禁用 / Disable」） | 点击菜单栏 LuLu 图标确认处于 **Enabled** 状态 |

---

## 二、LuLu 全局偏好设置规格（Preferences）

对应 LuLu 界面 **Settings / Preferences**（底层位于 `/Library/Objective-See/LuLu/preferences.plist`）：

| 设置项（UI / Key） | 推荐值 | 作用与安全边界说明 |
| --- | :---: | --- |
| **启用防火墙**（`disabled`） | `False`（启用） | 必须保持开启 |
| **被动模式**（`passiveMode`） | `False`（关闭） | 必须关闭，否则仅记录或按默认动作放行、失去交互拦截能力 |
| **严格拦截模式**（`blockMode`） | 按需（默认 `False`） | `False` 为未知连接弹窗询问；设为 `True` 会静默拦截所有无规则程序（更严但日常较繁琐） |
| **Allow Apple Programs**（`allowApple`） | `True`（建议开启） | 避免 macOS 系统组件频繁弹窗干扰 |
| **Allow Already Installed**（`allowInstalled`） | `True`（装后按下方清理 Claude 旧规则） | **关键**：首次安装开启后，LuLu 会给已安装的 `Claude.app` 生成宽泛允许规则，**必须手动删除或用下方精确规则覆盖** |
| **Allow DNS Traffic**（`allowDNS`） | `True` | 允许系统 DNS（实际防 DNS 泄露由 Clash Verge `127.0.0.1:53` + `respect-rules: true` 保证） |
| **Allow Localhost**（`allowLocalHost`） | **`False`（必须关闭！）** | **决定 LuLu 是否区分 `17897` 与 `7897` 的核心开关**；若开启，任何脱管或终端直开的 Claude 均可绕过 `17897` 直接偷走 `127.0.0.1:7897` |

### 为什么必须关闭 `Allow Localhost`（`allowLocalHost = False`）？

| 模式 | `allowLocalHost` | 安全效果 | 风险与体验 |
| --- | :---: | --- | --- |
| **严格模式（唯一推荐，启动器第 09 项默认强校验）** | **`False`（关闭）** | LuLu **在内核层连本地回环也逐端口管控**：Claude **只允许连 `127.0.0.1:17897`**，即使 `17897` 门禁已关闭、桌面端静默更新脱管或终端直敲 `claude`，尝试连接 `127.0.0.1:7897`（Clash）也会被内核直接拒绝！ | 只需先给 `Claude 安全启动.app`（`/Applications/Claude 安全启动.app` 或 `~/Applications/Claude 安全启动.app`）配一条 `Allow 127.0.0.1:*`（已有 `Allow *:*` 的 Chrome / Clash Verge / Apple 系统程序不受影响） |
| **宽松模式（已废弃，存在绕过门禁漏洞）** | `True`（开启） | LuLu 对所有 `127.0.0.1:*` 无条件放行，导致 Claude 的 `Allow 127.0.0.1:17897 + Block *:*` **对 `127.0.0.1:7897` 完全失效** | **已知实战漏洞**：若 `~/.zshrc` 写了 `7897` 或 `ShipIt` 重启脱管，Claude 会在门禁关闭后继续静默联网！ |

---

## 三、Claude 全链路出站规则矩阵（Rules 全部规格）

> **核心原则**：
> 1. **优先配置目录级规则（Directory Rule）**，覆盖 Electron 全部 Helper（Renderer / GPU / Plugin / Crashpad）以及 CLI 多版本更新目录，避免漏掉子进程或升级后规则失效。
> 2. **先清旧宽泛规则**：在 LuLu `Rules` 窗口搜索 `Claude` / `Anthropic` / `ShipIt`，**删除所有 `Allow *:*` 宽泛放行规则**。
> 3. **LuLu 规则匹配优先级**：更精确的端口规则（`127.0.0.1:17897`）优先于通配规则（`*:*`），因此对同一目标配两条规则 **`Allow 127.0.0.1:17897` + `Block *:*`** 即可实现「仅允许走门禁，其余一切外部直连全部封死」。

### 必须配置的核心规则（签名级跨版本通杀 + 目录级兜底）

> **为什么 IDE 扩展升级版本号不会让规则失效？**
> 经 `codesign -dvv` 实测，以下三处 Claude Code 原生二进制共享**完全相同的 Apple Developer ID 代码签名 Key**——`com.anthropic.claude-code:Developer ID Application: Anthropic PBC (Q6L2SF6YDW)`：
> - 终端 CLI：`$HOME/.local/share/claude/versions/2.1.xxx`
> - 桌面端内嵌 CLI：`$HOME/Library/Application Support/Claude/claude-code/2.1.xxx/.../claude.app`
> - IDE 扩展内置二进制：`$HOME/.antigravity/extensions/anthropic.claude-code-2.1.xxx-darwin-arm64/resources/native-binary/claude`
>
> LuLu 对已签名二进制默认按 **`Signing Identifier + Team ID`** 建组匹配，因此只要对其中任意一个二进制建了 **`Allow 127.0.0.1:17897` + `Block *:*`**，该签名级规则就会**跨目录、跨版本号永久通杀全部三处 Claude Code 二进制**（切勿把整个 `.antigravity/extensions/` 父目录封掉，否则会误杀其他 IDE 插件）。

| # | 目标对象（Process / Directory / Signing Key） | 匹配方式 | 规则 1（放行门禁） | 规则 2（封死直连） | 目的与防线作用 |
| :---: | --- | :---: | --- | --- | --- |
| **1** | `/Applications/Claude.app/Contents/Frameworks/Squirrel.framework/Versions/A/Resources/ShipIt` | 代码签名 / 进程 | **无（严禁放行）** | **Block** `* : *` | 封死更新器联网（注：因更新包可由主进程经 `17897` 下载，本规则须配合安全启动器的 **`ShipIt` `chmod -x` 权限锁 + 后台脱管查杀** 共同生效） |
| **2** | `/Applications/Claude.app` | **目录级**（无版本号） | **Allow** `127.0.0.1 : 17897` | **Block** `* : *` | 一网打尽桌面端主进程、`Claude Helper`（Renderer/GPU/Plugin）以及 `Contents/Helpers/` 下全部独立辅助程序（如 `post-update-check`、`chrome-native-host`） |
| **3** | `com.anthropic.claude-code`（选择任意一个 `claude` 二进制添加即可自动按代码签名建组） | **代码签名级**（跨版本永久生效） | **Allow** `127.0.0.1 : 17897` | **Block** `* : *` | **一条规则永久通杀**终端 CLI、桌面端内嵌 CLI 及 IDE 扩展（无论升级到 `2.1.124` 还是 `3.0.0`，不随目录版本号变化失效） |
| **4** | `$HOME/.local/share/claude/versions` 与 `$HOME/Library/Application Support/Claude/claude-code` | **目录级**（无版本号，双保险） | **Allow** `127.0.0.1 : 17897` | **Block** `* : *` | 为无版本号的父目录再加一层目录级兜底，防止未来出现未签名或更换签名 ID 的辅助子进程偷跑 |

### 配套放行规则（当关闭 `Allow Localhost` 或开启 `Block Mode` 时必配）

| # | 目标对象 | 放行目标 | 目的 |
| :---: | --- | --- | --- |
| **A** | `$HOME/Applications/Claude 安全启动.app` | **Allow** `127.0.0.1 : 7897`、`127.0.0.1 : 53`（或允许全部本地回环） | 允许安全启动器通过本地 Clash 代理与 Clash DNS 执行 9 项检测及 15s 看门狗复查 |
| **B** | Clash 客户端与核心（如 `/Applications/Clash Verge.app`、`verge-mihomo`） | **Allow** `* : *` | 保证代理核心正常连接海外落地节点与 DoH 上游 |

---

## 四、LuLu 界面逐条照抄配置表（共 6 组 · 11 条规则）

> **一键生成本机精确路径（省去手动替换用户名与版本号）**：
> 在仓库根目录运行内置只读脚本，直接输出适合你这台 Mac 的完整路径（不修改任何系统或 LuLu 文件）：
> ```bash
> ./scripts/print-lulu-paths.sh
> ```
>
> **操作入口**：点击顶部菜单栏 **LuLu 图标 → `Rules...` → 左下角 `+`（Add Rule）**。
> **填写技巧**：
> 1. 先在 `Rules...` 里搜索 `claude`，**删掉** LuLu 首次安装自动生成的任何宽泛 `Allow *:*` 规则。
> 2. `~/Library` 和 `~/.local` 默认在 Finder 隐藏：把下面路径里的 `<你的用户名>` 换成你自己的 macOS 用户名（在终端敲 `whoami` 可查），**直接粘贴到 `Program path` 输入框**，或点 `Browse` 后按 **`⌘⇧G`** 粘贴路径选中即可。
> 3. `Claude Helper` 与 `ShipIt` 位于 `/Applications/Claude.app` 包内：点 `Browse` 按 **`⌘⇧G`** 粘贴完整路径即可直接定位。

### 完整 11 条规则照抄表

| 组别 | 序号 | `Program path`（把 `<用户名>` 换成你的本机用户名） | `Remote address/domain` | `Remote port` | Action | 作用 |
| --- | :---: | --- | :---: | :---: | :---: | --- |
| **组 1：桌面端主进程** | 1 | `/Applications/Claude.app` | `127.0.0.1` | `17897` | **Allow** | 放行桌面端走本地安全门禁 |
| | 2 | `/Applications/Claude.app` | `*` | `*` | **Block** | 封死桌面端主进程一切外网直连 |
| **组 2：桌面端 Helper** | 3 | `/Applications/Claude.app/Contents/Frameworks/Claude Helper.app/Contents/MacOS/Claude Helper` | `127.0.0.1` | `17897` | **Allow** | 覆盖全部 4 个 Helper（Renderer / GPU / Plugin / Helper）走门禁 |
| | 4 | `/Applications/Claude.app/Contents/Frameworks/Claude Helper.app/Contents/MacOS/Claude Helper` | `*` | `*` | **Block** | 封死全部 Helper 外网直连 |
| **组 3：静默自动更新器** | 5 | `/Applications/Claude.app/Contents/Frameworks/Squirrel.framework/Versions/A/Resources/ShipIt` | `*` | `*` | **Block** | **仅拦截不放行**，阻止静默更新覆盖并重置双端锁 |
| **组 4：Claude Code 签名组** *(跨版本通杀)* | 6 | `/Users/<用户名>/.local/share/claude/versions/<当前版本号>` *(如 `2.1.331`)* | `127.0.0.1` | `17897` | **Allow** | LuLu 自动按签名 `com.anthropic.claude-code` 建组，**永久通杀终端 CLI、桌面内嵌 CLI 与 IDE 插件新旧版本** |
| | 7 | `/Users/<用户名>/.local/share/claude/versions/<当前版本号>` | `*` | `*` | **Block** | 封死所有签名一致的 Claude Code 二进制外网直连 |
| **组 5：终端 CLI 目录双保险** | 8 | `/Users/<用户名>/.local/share/claude/versions` | `127.0.0.1` | `17897` | **Allow** | 无版本号目录级兜底（放行门禁） |
| | 9 | `/Users/<用户名>/.local/share/claude/versions` | `*` | `*` | **Block** | 无版本号目录级兜底（封死直连） |
| **组 6：桌面内嵌 CLI 目录双保险** | 10 | `/Users/<用户名>/Library/Application Support/Claude/claude-code` | `127.0.0.1` | `17897` | **Allow** | 覆盖桌面端内嵌 CLI 目录（放行门禁，无版本号依赖） |
| | 11 | `/Users/<用户名>/Library/Application Support/Claude/claude-code` | `*` | `*` | **Block** | 覆盖桌面端内嵌 CLI 目录（封死直连） |

> **避坑提醒**：
> - **不要**按带版本号的 IDE 扩展路径（如 `~/.antigravity/extensions/anthropic.claude-code-2.1.xxx-...`）单独写死，更**不要**封整个 `extensions` 父目录（会误杀其他插件）；**组 4** 的签名级规则已自动跨版本覆盖 IDE 插件内的原生 `claude` 二进制。
> - 添加完成后，在 LuLu `Rules` 里分别核对这 6 组（UI 显示名分别为两组 `Claude`、`ShipIt`、`<当前版本号>`、`versions`、`claude-code`），共 **11 条规则**，且没有任何残留的 `Allow *:*` 即可。

---

## 五、已知边界与验收方法

### 已知边界（务必知晓）
1. **Cowork 虚拟机（VM）**：Claude Desktop 的 Cowork VM 内部流量运行在虚拟网络中，**不受**宿主 `17897` 门禁及宿主应用级 LuLu 规则约束。
2. **第三方脱管 MCP / 独立子进程**：不在上述规则覆盖范围内的外部工具（如独立安装的 `node` / `python` MCP 服务）不会命中 Claude 规则，其出站依赖系统代理 / Clash TUN 全局模式兜底。

### 快速验收步骤
1. 在「Claude 安全启动」主界面确认 **第 09 项「LuLu 防火墙激活与 17897 严格规则」** 呈绿灯 `在线 · 严格回环拦截 · XX 条规则已验`（启动器已直接实读 `/Library/Objective-See/LuLu/preferences.plist` 与 `rules.plist`，自动校验 `disabled=false`、`passiveMode=false`、`allowLocalHost=false` 且无宽泛 `Allow` 残留）。
2. 确认 LuLu `Rules` 列表中已给 `Claude 安全启动.app` 添加 `Allow 127.0.0.1:*`，且上述 **6 组共 11 条 Claude 规则**均处于启用态。
3. 正常通过「Claude 安全启动」点击 **「安全打开」**，验证 Claude 桌面端与终端都能经 `127.0.0.1:17897` 流畅对话；门禁关闭时尝试在普通终端执行 `claude` 应被立即阻断。

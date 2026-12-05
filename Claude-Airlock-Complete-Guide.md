# Claude Airlock（Claude 安全启动 v2.4）— 单文件全栈复刻、设计规范、LuLu 规则与开源总指南

> **一文通吃**：本文件整合了 **「Claude 安全启动（AEGIS GATE）」** 的全部设计、实现、部署与验收规格——包括 **四层零偷跑防护架构、原创液态玻璃 Logo 工艺、Aura Bento 亮/暗双主题前端规格、9 重 Fail-Closed 检测、双端强制锁定、多订阅白名单可视化多选（自动脱敏）、Clash 防 DNS 泄露配置、LuLu 4.5+ 6 组 11 条内核级防火墙规则**，以及**可直接交给 AI 助手（Claude Code / Codex / Cursor / Antigravity 等）在任意 Mac 上从零生成同款原生 SwiftUI 软件的完整总提示词**。
>
> **隐私声明**：本文档所有示例 IP 均使用 RFC 5737 文档测试段（`198.51.100.x` / `203.0.113.x`），所有订阅名称、UID 与路径均已彻底脱敏，不含任何个人敏感信息；实机运行时用户配置仅以 `0600` 权限存放于本机 `~/Library/Application Support/claude-guard/config.json`。

---

## 一、定位、四层架构与客观边界

### 1. 真实定位与 6 条客观边界（使用前必读）
本方案是一套 **macOS 原生降低 Claude 误直连、出口 IP 漂移与 DNS 泄露风险的辅助启动门禁 + 本地代理中继 + 双端执行锁 + 防火墙联动工具**。它**不构成“绝对防封保证”**，也**不承诺“0ms / 零空窗 / 绝对零字节泄漏”**：

1. **第三方参考分 ≠ 官方风控结论**：`ip.net.coffee` 仅提供第三方 IP 声誉参考；官方风控还涉及账号注册地、支付方式与使用政策，网络层门禁无法覆盖这些维度。
2. **异步事件与共享代理快照间隙**：`SCDynamicStore` / `kqueue` / 250ms 控制器复查 / 15s 同链路探测可在异常后迅速切断本地门禁并强杀受管进程，但无法追回已进入外网的数据包。
3. **第 7 项默认跳过直连公网 IPv6 探针**：为避免任何未经代理的公网发包，默认仅检查本机 `ifconfig` 无公网 IPv6 且 Clash 核心 `ipv6 == false`（`nil` 严格拦截）。
4. **LuLu `Allow Localhost` 必须关闭（`allowLocalHost = False`）**：开启 `Allow Localhost` 会让 LuLu 无条件放行所有 `127.0.0.1:*`，导致 Claude 规则无法拦截 `127.0.0.1:7897`；`v0.0.2` 起启动器第 09 项与 250ms 快检默认实读 `preferences.plist` 与 `rules.plist`，强校验 `disabled=false`、`passiveMode=false`、`allowLocalHost=false` 且无非 `17897` 放行规则。
5. **Cowork VM、浏览器 OAuth 与脱管子进程**：Claude Desktop 的 Cowork 虚拟机内部网络、终端首次登录唤起的默认浏览器 OAuth 页面以及独立后台服务（如外部 MCP daemon）不受宿主 `17897` 门禁约束；未开 Clash TUN 时系统默认 DNS 仍走路由器/运营商 DNS，建议同步开启 TUN 并核对浏览器代理与出口 IP 性质（第三方评分高不代表非机房共享段）。
6. **`chmod` 锁升级重置与 `ShipIt` 防脱管**：仅封 `ShipIt` 联网无法阻止主进程经 `17897` 下载更新包后由本地 `ShipIt` 换包并脱管重启；`v0.0.2` 新增 `ShipIt` `chmod -x` 权限锁、`DISABLE_AUTOUPDATER=1` 注入、`~/.local/share/claude/versions` `kqueue` 新版本自动补锁、常驻脱管进程查杀以及 `~/.zshrc` `claude()` Shell 护栏脚本（`scripts/install-shell-guard.sh`）。

### 2. 四层纵深防护架构

```text
┌──────────────────────────────────────────────────────────────────────────────┐
│ Layer 0 · 客户端全端强锁 + Shell 护栏 + 常驻防脱管                              │
│  · Claude.app + ShipIt：chmod a-x 锁定（瞬时启动桌面端时不解锁 ShipIt）          │
│  · Claude CLI：kqueue 监听 versions 目录，新装版本自动补锁 + DISABLE_AUTOUPDATER │
│  · Shell 护栏：~/.zshrc 拦截非 17897 裸跑 claude；常驻守护实时查杀脱管进程        │
└───────────────────────────────────────┬──────────────────────────────────────┘
                                        │ 强制经本地门禁
                                        ▼
┌──────────────────────────────────────────────────────────────────────────────┐
│ Layer 1 · Claude 安全启动.app（原生 SwiftUI + Network.framework，零第三方依赖） │
│  · 启动前 9 项 Fail-Closed 核验 + 显式三态路由与全 7 目的地逐主机出站门控        │
│  · 每代次独立独占绑定 127.0.0.1:17897（原子派生许可 + 联合端口释放屏障）         │
│  · 五层看门狗：SCDynamicStore / kqueue 进程与文件 / 250ms 控制器 / 15s 同链路   │
│  · 两阶段原子断流：① 立即 TCP RST 断流 → ② SIGSTOP 冻结 → ③ SIGKILL → ④ 警报   │
└───────────────────────────────────────┬──────────────────────────────────────┘
                                        │ 内核级出站过滤
                                        ▼
┌──────────────────────────────────────────────────────────────────────────────┐
│ Layer 2 · LuLu 4.5+ 开源防火墙（macOS Network Extension，6 组 11 条规则）       │
│  · 封死 ShipIt 静默更新器（Block *:*）                                         │
│  · 桌面端主进程/Helper + com.anthropic.claude-code 跨版本签名通杀 + 目录双保险 │
│  · 全部仅放行 127.0.0.1:17897，其余一切外部直连全部 Block *:*                  │
└───────────────────────────────────────┬──────────────────────────────────────┘
                                        │ 代理上游出口
                                        ▼
┌──────────────────────────────────────────────────────────────────────────────┐
│ Layer 3 · Clash（Verge Rev / Mihomo Party）纯净出口与 DNS 防泄露               │
│  · 推荐 Global + 固定叶子节点（兼容 Rule 静态保守判定与合法 dialer-proxy）      │
│  · DNS 监听 127.0.0.1:53，respect-rules: true，海外 DoH 经代理防 CN/HK/MO 泄露 │
│  · 宿主 Wi-Fi / iPhone USB 设「仅本地链接」，防止手机热点下发公网 IPv6           │
└──────────────────────────────────────────────────────────────────────────────┘
```

---

## 二、原创 Logo 设计与 Apple Squircle 制作规范

**铁律：严禁借用 Claude 官方太阳/星芒图标！** 采用 100% 原创、放大加深的 **「液态玻璃双翼光盾（Liquid Glass Aegis Gate）」**：
- **左翼**：深翡翠青到明翠绿（`#046C5B → #059669 → #10B981`）半透明立体琉璃玻璃；
- **右翼**：深蓝宝石到电光冰蓝（`#1E40AF → #2563EB → #60A5FA`）通透折射水晶玻璃，高对比醒目不发淡；
- **中央**：两翼围合出一道垂直纯净门禁通道，顶部圆弧缺口处悬浮一颗发光薄荷核心球；
- **底板**：极净珠光冷白渐变（`#FAFCFF → #E8EFF7`），盾体高度占满约 79%（上下仅留 ~10–11% 呼吸边距），在 `24×24px`~`56×56px` Dock 尺寸下轮廓依旧清晰锐利。

### AI 生图 Prompt（可直接复刻）
```text
Generate a single ultra-refined, Apple Design Award–level macOS application icon artwork (1024x1024 square, edge-to-edge full-bleed luminous frosted pearl-ceramic background, NO outer frame, NO text, NO letters, NO starburst/sunburst shapes).

Concept — "Liquid Glass Aegis Gate":
- Background: Ultra-clean soft luminous off-white to cool pearl-silver gradient (#FAFCFF to #E8EFF7) with barely-perceptible studio light diffusion.
- Centerpiece (generous ~20% margin on all sides): A sleek, sculptural rounded shield silhouette forged from multi-layered translucent liquid glass. Two elegantly interlocking glass wings (deep emerald-teal #0D9488 -> vibrant jade #10B981 on the left, translucent frosted glacier-glass with subtle sapphire-indigo chromatic edge refraction #3B82F6 on the right) form a crisp protected vertical gate/passage in the center, crowned by a luminous glowing mint-white precision keystone orb.
- Aesthetic: Museum-grade Swiss precision meets Apple's latest Liquid Glass depth language. Razor-clean silhouette, silky specular rim highlights, soft natural ambient occlusion shadow on the pearl surface, zero clutter, unmistakably iconic even at 24x24px.
- Strictly NO Claude official starburst/spark logo, NO text, NO dark heavy gaming vibes.
```

### 原生 Apple Continuous Curvature `.icns` + 窗内 `AppIconMark.png` 工艺
使用原生 SwiftUI `RoundedRectangle(cornerRadius: ..., style: .continuous)`（仓库内置 `scripts/gen_icon.swift`）：
1. **Dock 图标（`Resources/AppIcon.icns`）**：在 `1024×1024` 透明画布居中 `824×824` 连续曲率方块（`cornerRadius = 185.4pt`），叠加顶部高光内描边与双层柔和物理阴影，经 `sips` + `iconutil` 打包全部 10 组尺寸（`16x16` ~ `512x512@2x`）。
2. **窗口内高清图标（`Resources/AppIconMark.png`）**：无透明外边距的 `256×256` 连续曲率方块（`cornerRadius = 57.6pt`），在窗口左侧栏以 `48×48pt`（`cornerRadius = 11`）醒目渲染；黑夜模式下自动附加 `white @ 18%` 玻璃切边与翡翠微光，自然融嵌于深曜石底面。

---

## 三、前沿美学设计系统（Aura Bento 液态玻璃双栏控制中心）

### 1. 默认明亮 + 一键切换黑夜 Design Tokens（WCAG AA ≥ 5:1）

| 语义 Token | 明亮模式（Light · 默认） | 黑夜模式（Dark · Obsidian） | 用途 |
| --- | --- | --- | --- |
| `stageCanvas` | `#FAFBFD` | `#0B0E14` | 右侧核验舞台 & 设置页底色 |
| `sidebarCanvas` | `#EEF3F9`（叠双翼极光径向微光） | `#10151D` | 左侧 `296pt` 控制栏 |
| `cardSurface` | `#FFFFFF` | `#161C26` | 雷达卡、遥测卡、清单卡、选中目标卡、设置卡 |
| `unselectedCardSurface` | `white @ 64%` | `white @ 3.8%` | 未选中启动目标卡 |
| `recessedTrack` | `#E4ECF4` | `white @ 8.5%` | 亮/暗切换槽、键帽底、开关 OFF 轨道、禁用 CTA |
| `cardElevated` | `#FFFFFF` | `#202836` | 滑动 Thumb、悬停圆钮、运行态会话胶囊 |
| `cardBorder` / `innerBevelTop` | `rgba(199,212,227,0.64)` / `white @ 96%` | `white @ 9.5%` / `white @ 14%` | 卡片描边与 1px 顶部高光玻璃切边 |
| `primaryText` | `#111825` | `#F2F7FD` | 主标题、检测项标题、关键指标值 |
| `secondaryText` | `#57677B` | `#ACBACF` | 检测说明文字、副标题 |
| `tertiaryText` / `chevronColor` | `#7C8B9F` / `#8594A8` | `#8595AC` / `#8F9FB8` | 行号 `01~09`、右侧展开箭头 |
| `brandTeal` / `brandGlacier` | `#0C937E` / `#2D6FE7` | `#2DDAB4` / `#6BADFF` | 呼应原创 Logo 左右双翼色彩 |
| `ctaStart → ctaEnd` | `#0EA281 → #1B79CD` | `#18BB90 → #2783E6` | 主 CTA「安全打开 / 保存并重新检测」液态渐变 |
| `emerald` / `amber` / `crimson` | `#0E9E6C` / `#B45309` / `#D22E3D` | `#33DA98` / `#FBBD4A` / `#FB6E78` | 通过 / 警示与人工放行 / 拦截与安全关闭 |

### 2. 空间布局与防裁切精确尺寸表

- **主窗口**：`912 × 638pt`（`minSize: 840 × 604pt`），透明一体标题栏（`.fullSizeContentView` + `titleVisibility = .hidden` + `titlebarAppearsTransparent = true` + `isMovableByWindowBackground = true`）。
- **左侧控制栏（固定 `296pt`）**：
  - 顶部避让交通灯 `22pt` → `48×48pt` 原创液态玻璃光盾 Logo + `Claude 安全启动 / AEGIS GATE · v2.4`；
  - **圆形安全雷达卡**：`58pt` 渐变进度圆环（外光晕 `66pt`）+ 中心 `9 / OF 9` + 单行锐利文案（杜绝 CJK 孤字折行）+ 隔 `13pt` 的 9 段激光进度条；
  - **非对称双格遥测 Bento**：左格 `出口地址` 固定 `146pt`（`11.2pt monospaced` + `minimumScaleFactor(0.84)`，完整展示 `***.***.100.42` 零省略），右格 `落地节点` 自适应宽度；
  - **启动目标双卡**：`Claude 桌面端` / `Claude Code 终端`（终端模式下方展开目录条，自动把 `$HOME` 折叠为 `~`）；
  - **双端强制锁定条**：`双端已强制锁定（切换 ↕）` / `点击锁定双端入口（锁定 →）`；
  - **底部操作区**：主 CTA 高 `42pt`（带 `⌘↩` 键帽）；次级「安全关闭 / 全部安全关闭」**空闲时隐藏**，仅运行态在下方隔 `10pt` 以 `32pt` 柔和玫瑰描边样式呈现，彻底防误触。
- **右侧核验主舞台（`615pt`）**：
  - 顶栏：标题 + 极简 `☀ | ☾` 亮/暗切换滑块（点击实时同步 `NSWindow.appearance` 并持久化）+ `重检 ⌘R` + `日志` + `设置 ⌘,`；
  - 动态状态横幅：运行态显示 `共享门禁守护中 · N 个受管会话` 及精简胶囊（`桌面端 · 48210 ×` / `repo · 48504 ×`，用 `String(pid)` 禁用本地化逗号，超过 3 会话自动右缘淡出）；
  - 01~09 核验清单卡：垂直内边距 `8.2pt`，右侧实测胶囊 `maxWidth: 310`（确保第 06 项 `ECS:***.***.113.0(JP) · DNS:Cloudflare` 完整不省略），第 04 项掩码 IP 等宽插值清晰不粘连；仅在显式展开或存在内联恢复按钮时箭头向下旋转 `90°`；底部栏一键「展开全部详情 / 收起全部详情」。
- **固定三区高定设置面板（`580 × 720pt`）**：
  - 固定顶部 Header + 中部 `ScrollView` 四卡（界面主题 / 出口与声誉校验 / 订阅白名单（支持多选）与代理策略 / 终端启动偏好）+ 固定底部 Action Bar，4 张卡圆角全部完整浮空零裁切；
  - **零门槛首次接入体验**：未完成基础配置时主界面顶部展示「首次使用？2 步完成安全门禁配置」引导横幅；设置页「出口与声誉校验」卡右上角内置 **「读取当前代理出口」**（严格先过业务与目标路由门控、零直连发包、自动拦截受限地区），一键填入期望出口 IPv4 与国家代码；
  - **多订阅白名单与可视化多选**：自动只读解析本机活跃 Clash 客户端已导入的全部订阅列表供直接多选（标注「当前使用」与「已允许」状态，未配置时提供「一键勾选当前」），右上提供一键 **「刷新列表」** 与 **「显示/隐藏地址」** 小眼睛；支持展开 **「手动添加订阅地址」**（默认 `SecureField` 密文保护）追加多条自定义规则；
  - **自研不失焦液态翡翠开关 `AegisToggleSwitch`** + 陶瓷滑块终端选择器 + 无千位逗号数字输入（如 `6000`）。

---

## 四、九重 Fail-Closed 门禁、双端锁定与后台守护机制

### 1. 九项启动前安全核验（全绿才可点「安全打开」）

| # | 检测项 | 底层实现 | Fail-Closed 策略 |
| :---: | --- | --- | --- |
| **01** | **Clash 代理核心运行中** | 白名单执行 `/bin/ps -axww -o pid=,args=` 匹配 `verge-mihomo` / `mihomo` / `clash-meta` | 仅 GUI 无核心判失败 |
| **02** | **当前订阅匹配允许订阅（支持多选）** | 只读解析 `profiles.yaml` / `profile.yaml` 的全部可选订阅列表与 `current` 订阅 URL、Host、UID、名称（自动过滤 `merge/script/rules/proxies/groups` 辅助项） | 支持在 `allowedProfiles` 中配置多个允许订阅（多订阅时标题自动标示 `（N 项）`，向下兼容旧单订阅字段自动迁移）；单条配置了 URL 时严格规范化精确匹配（UI/日志自动脱敏为 `http://***.***.x.y:port/sub-***`），否则回退比对 Host/UID/名称；命中任一白名单即放行，全空或均不匹配必拒 |
| **03** | **系统代理或 TUN 已开启** | TCP 探测 `127.0.0.1:<proxyPort>` + `scutil --proxy` + `tun.enable` / `ifconfig` 含 `198.18.0.1` | 代理端口可达 **且**（系统代理 **或** TUN 激活） |
| **04** | **出口 IP 严格等于目标 IP** | 先过业务路由与逐主机门控（未授权零发包）→ 并发经代理查 `claude.ai/cdn-cgi/trace`、`anthropic.com/cdn-cgi/trace`、`ipinfo.io/ip` 与 `api.anthropic.com/v1/messages` | `claude.ai` 与交叉源 IP 严格一致、国家匹配且 API 返回 2xx–4xx |
| **05** | **ip.net.coffee 参考分达标** | 路由门控严格先于缓存 → 经代理查 `/api/iprisk/<IP>` 校验分数、CIDR 包含出口 IP 且国家匹配 | 分数过低/地区受限硬拦；仅接口故障且 #04 通过时允许 24h `0600` 缓存回退或单次人工确认放行 |
| **06** | **Clash DNS 出口未见受限地区** | 经路由门控 → `dig` 抽检实际回环 `dns.listen`（`127.0.0.1:53`）查 `whoami.ds.akahelp.net` 与 `o-o.myaddr.l.google.com` → 校验非 `CN/HK/MO/RU/BY/KP/IR/CU/SY` | 外部归属回退链 `ip-api.com → ipinfo.io → ipwho.is` 逐主机过门控；无响应或未知均拦 |
| **07** | **无公网 IPv6 且核心 IPv6 关闭** | 解析 `ifconfig` 无公网 IPv6 + 控制器 `/configs` 严格确认 `ipv6 == false`（默认跳过直连 IPv6 探针） | `coreIPv6 == nil` 视为未验证拦截 |
| **08** | **Clash 全局模式与固定节点正常** | `OutboundGateEvaluator` 解析 `/configs`、`/proxies`（Rule 模式下保守解析 `/rules`，遇不可静态判定规则即 `.unverified`）→ 递归展开叶子节点与 `dialer-proxy` | 禁止 `direct`、`DIRECT`/`REJECT`、`URLTest`/`Fallback`/`LoadBalance` 动态组；延迟 ≤ `maxLatencyMs` |
| **09** | **LuLu 防火墙激活与 17897 严格规则** | 纯 Swift 实读 `/Library/Objective-See/LuLu/preferences.plist` 与 `rules.plist` + `systemextensionsctl list` | 扩展与主程序在线，且 `disabled=false`、`passiveMode=false`、默认要求 `allowLocalHost=false`，并核验 Claude 6 组规则齐全且零非 `17897` 放行残留（250ms 热路径同步复核偏好） |

### 2. 全端强制锁定与常驻防脱管（`ClaudeAppLock` + `ProcessGuard`）
- **覆盖范围**：`/Applications/Claude.app/Contents/MacOS/Claude` + `Squirrel.framework/.../ShipIt` + `~/.local/bin/claude` / `/opt/homebrew/bin/claude` / `/usr/local/bin/claude` 真实目标 + `~/.local/share/claude/versions/*` 全部已安装版本。
- **瞬时解锁与防更新**：启动器打开时自动确保全部去掉执行权限；点击「安全打开」时**仅瞬时解锁目标单个二进制**（启动桌面端时**不解锁 `ShipIt`**，并向桌面端与终端注入 `DISABLE_AUTOUPDATER=1` 与 `CLAUDE_AIRLOCK_GUARDED=1`），在 `defer` 中立即锁回。
- **常驻防脱管与新版本自动补锁**：应用常驻期间通过 `kqueue EVFILT_VNODE` 监听 `~/.local/share/claude/versions` 叠加 `1s` 定时巡检（桌面端退出后追加 `+0.4s / +1.2s / +2.5s / +4.5s` 密集复检）：发现新装 CLI 或 `ShipIt` 覆写立即自动补锁，发现任何未归属当前受管会话的 `Claude.app` / `ShipIt` / 终端及 IDE `claude` 进程立即 `SIGSTOP + SIGKILL` 查杀并通知。
- **配套 Shell 护栏**：运行 `./scripts/install-shell-guard.sh` 在 `~/.zshrc` 写入 `claude()` 拦截函数，阻断普通终端经裸 `127.0.0.1:7897` 直接运行 `claude`。
- **系统权限**：锁定 `/Applications/Claude.app` 与 `ShipIt` 需在「系统设置 → 隐私与安全性 → App 管理」勾选「Claude 安全启动」（每次重编新签名后需先关再开一次）；CLI 二进制位于用户目录无需额外授权。

### 3. 五层实时看门狗与两阶段原子断流（`LocalGateProxy` + `ProcessGuard`）
- **共享独占门禁**：每代次独立绑定 `127.0.0.1:17897`（禁用地址复用），桌面端注入 `--proxy-server=http://127.0.0.1:17897`（严禁 `--proxy-bypass-list=<-loopback>`），桌面与终端均清除 `NO_PROXY` 并齐设大小写 `HTTP(S)_PROXY`/`ALL_PROXY` + `NODE_USE_ENV_PROXY=1`。
- **五层监控**：① `SCDynamicStore` 监听系统代理/IPv4 变更；② `kqueue EVFILT_PROC` 监听 Clash 核心、LuLu 扩展与主程序退出；③ `kqueue EVFILT_VNODE` 监听 `profiles.yaml` 变更；④ 独立并发队列 250ms 零子进程本地看门狗（全新 `freshEnv` + 单调 `800ms` 预算，失联超 `1500ms` 必断）；⑤ 15s 同链路远端出口复查（过 `EpochCancellationToken` 原子许可）。
- **两阶段断流（绝不改动或关闭 Clash）**：
  - **Phase 1（微秒级非阻塞）**：递代次 → 撤销 Token → `LocalGateProxy.initiateImmediateCutoff()` 立即 `forceCancel()` 全部活跃 TCP 隧道连接并取消监听器（登记 `PortReleaseLease`）→ 推送警报通知。
  - **Phase 2（离队 `teardownQueue`）**：确认监听取消并回收探针许可 → 对受管进程树执行 `SIGSTOP → SIGKILL`（用户主动点「安全关闭」则为先 `SIGTERM` 优雅等待再 `SIGKILL`），清理临时 `0700` 脚本。

---

## 五、Clash Verge Rev 防 DNS 泄露与主机 IPv6 收敛

### 1. Clash Verge Rev 全局扩展脚本（`scripts/clash-dns-override.js`）
在 Clash Verge Rev 的全局覆写脚本（`Script.js`，切勿改原始订阅 YAML）中确保 `ipv6: false`、`dns.listen: "127.0.0.1:53"` 与 `respect-rules: true`：

```javascript
function main(config) {
  config.ipv6 = false;
  config.dns = {
    ...(config.dns || {}),
    enable: true,
    listen: "127.0.0.1:53",
    ipv6: false,
    "enhanced-mode": "fake-ip",
    "fake-ip-range": "198.18.0.1/16",
    "respect-rules": true,
    "fake-ip-filter": ["*.lan", "*.local", "*.arpa", "time.*.com", "ntp.*.com"],
    "default-nameserver": ["223.5.5.5", "119.29.29.29"],
    "proxy-server-nameserver": ["https://dns.alidns.com/dns-query", "https://doh.pub/dns-query"],
    "direct-nameserver": ["https://dns.alidns.com/dns-query", "https://doh.pub/dns-query"],
    nameserver: ["https://1.1.1.1/dns-query", "https://dns.google/dns-query"],
  };
  delete config.dns.fallback;
  delete config.dns["fallback-filter"];
  return config;
}
```

### 2. 主机 IPv6 收敛（防手机热点下发国内公网 IPv6）
```bash
# 仅保留 fe80:: 局域网发现，彻底去掉运营商公网 IPv6（不影响 AirDrop 与正常上网）
sudo networksetup -setv6LinkLocal "Wi-Fi"
# 如使用 iPhone USB 共享网络可同步执行：
sudo networksetup -setv6LinkLocal "iPhone USB"
# 恢复默认自动：
# sudo networksetup -setv6automatic "Wi-Fi"
```

---

## 六、LuLu 4.5+ 内核级出站防火墙完整配置规格（6 组 · 11 条规则）

### 1. 安装与全局设置（LuLu → Settings / Preferences）
- 安装：`brew install --cask lulu`，在 `系统设置 → 通用 → 登录项与扩展 → 网络扩展` 激活 `com.objective-see.lulu.extension`，保持主程序常驻在线。
- 全局开关：启用防火墙（未勾选 Disable）、关闭 Passive Mode、开启 `Allow Apple Programs` 与 `Allow DNS Traffic`。
- **`Allow Localhost` 必须关闭（严格锁死 `17897`）**：
  - 先在 LuLu `Rules...` 添加 **`[组 0]`**：`Program path = Claude 安全启动.app`（`/Applications/Claude 安全启动.app` 或 `~/Applications/Claude 安全启动.app`）→ `Allow 127.0.0.1:*`；
  - 再到 LuLu `设置 → 规则` **取消勾选「允许 localhost 流量 (Allow Localhost)」**（`allowLocalHost = False`），使内核连 `127.0.0.1:7897` 也禁止 Claude 直连，彻底封死脱管或裸跑绕过。

### 2. 核心 6 组 11 条规则照抄表
可先在仓库目录执行 `./scripts/print-lulu-paths.sh`（纯只读）一键打印本机用户名与已安装 Claude CLI 版本号的精确路径；再打开菜单栏 **LuLu → `Rules...`**，搜索 `claude`，**删除**自动生成的宽泛 `Allow *:*` 规则；点左下角 **`+`（Add Rule）** 逐条添加（隐藏路径可直接粘贴进 `Program path`，或点 `Browse` 按 **`⌘⇧G`** 粘贴路径选中）：

| 组别 | 序号 | `Program path` | `Remote address/domain` | `Remote port` | Action | 说明 |
| --- | :---: | --- | :---: | :---: | :---: | --- |
| **组 1：桌面端主进程** | 1 | `/Applications/Claude.app` | `127.0.0.1` | `17897` | **Allow** | 放行桌面端走安全门禁 |
| | 2 | `/Applications/Claude.app` | `*` | `*` | **Block** | 封死桌面端主进程一切外网直连 |
| **组 2：桌面端 Helper** | 3 | `/Applications/Claude.app/Contents/Frameworks/Claude Helper.app/Contents/MacOS/Claude Helper` | `127.0.0.1` | `17897` | **Allow** | 覆盖全部 4 个 Helper（Renderer/GPU/Plugin/Helper） |
| | 4 | `/Applications/Claude.app/Contents/Frameworks/Claude Helper.app/Contents/MacOS/Claude Helper` | `*` | `*` | **Block** | 封死全部 Helper 外网直连 |
| **组 3：静默自动更新器** | 5 | `/Applications/Claude.app/Contents/Frameworks/Squirrel.framework/Versions/A/Resources/ShipIt` | `*` | `*` | **Block** | **严禁放行**，阻止静默更新覆盖重置双端锁 |
| **组 4：Claude Code 签名组** *(跨版本永久通杀)* | 6 | `/Users/<用户名>/.local/share/claude/versions/<当前版本号>` | `127.0.0.1` | `17897` | **Allow** | 终端 CLI、桌面内嵌 CLI、IDE 扩展二进制均共享同一 Apple 签名 `com.anthropic.claude-code`（Team `Q6L2SF6YDW`），LuLu 按签名建组后**跨路径、跨版本永久自动生效** |
| | 7 | `/Users/<用户名>/.local/share/claude/versions/<当前版本号>` | `*` | `*` | **Block** | 封死全部同签名 Claude Code 二进制外网直连 |
| **组 5：终端 CLI 目录双保险** | 8 | `/Users/<用户名>/.local/share/claude/versions` | `127.0.0.1` | `17897` | **Allow** | 无版本号父目录兜底（放行门禁） |
| | 9 | `/Users/<用户名>/.local/share/claude/versions` | `*` | `*` | **Block** | 无版本号父目录兜底（封死直连） |
| **组 6：桌面内嵌 CLI 目录双保险** | 10 | `/Users/<用户名>/Library/Application Support/Claude/claude-code` | `127.0.0.1` | `17897` | **Allow** | 无版本号父目录兜底（若存在该目录） |
| | 11 | `/Users/<用户名>/Library/Application Support/Claude/claude-code` | `*` | `*` | **Block** | 封死桌面内嵌目录外网直连 |

> ⚠️ 切勿对 `.antigravity/extensions/`、`.vscode/extensions/` 或 `.cursor/extensions/` 整个父目录添加 Block 规则，以免误杀其他 IDE 插件；**组 4** 的签名级规则已跨版本覆盖 IDE 插件自带的原生 `claude` 二进制。

---

## 七、从源码一键编译、安装与全量隔离自测

仓库内包含全部 9 个原生 Swift 源码文件（`Models.swift`、`Logger.swift`、`ShellHelper.swift`、`LocalGateProxy.swift`、`ClashDetector.swift`、`CheckEngine.swift`、`ProcessGuard.swift`、`ContentView.swift`、`ClaudeGuardApp.swift`）与原创图标资源，仅需 macOS Xcode Command Line Tools 即可零依赖编译：

```bash
# 推荐：一键检查环境、编译签名、全量隔离自测并安全安装到 ~/Applications
chmod +x ./install.sh
./install.sh

# 或分步执行：
# 1. 编译与 ad-hoc 签名（兼容 Apple Silicon & Intel）
chmod +x ./build.sh
./build.sh

# 2. 校验签名完整性
codesign --verify --deep --strict "./build/Claude 安全启动.app"

# 3. 运行零侵扰隔离自测套件（绝不触碰运行中的 Claude、17897 与线上 ~/Library）
BIN="./build/Claude 安全启动.app/Contents/MacOS/claude-guard"
"$BIN" --self-test             # T2: 36 场景确定性门控、LuLu 实读校验、新 CLI 自动补锁、脱管查杀与逐主机外联计数测试
"$BIN" --test-fast-watchdog    # T3: 250ms 热路径、单调预算、IP 掩码、全链路日志脱敏与 0600 落盘
"$BIN" --test-gate-cutoff      # T4: 本地门禁断流、三态取消恢复与子进程默认拒绝
"$BIN" --test-lifecycle        # T5: 生产 ProcessGuard 全状态机、原子许可与慢 I/O
"$BIN" --live-check            # T6b: 本机只读元数据审计（零网络发包，exit 0/10 均正常）

# 4. 安装到用户应用程序目录并打开
mkdir -p ~/Applications
rm -rf ~/Applications/"Claude 安全启动.app"
cp -R "./build/Claude 安全启动.app" ~/Applications/
open -a ~/Applications/"Claude 安全启动.app"
```

---

## 八、发给 AI 编程助手的「单文件从零一键复刻总提示词」

如果你手头**只有这一份 `.md` 文件**（没有源码仓库），直接把本文件连同下方提示词发给你的 AI 助手（Claude Code / Codex / Cursor / Antigravity），即可在你的 macOS 上从零完整生成并部署同款应用：

```text
请严格阅读我附上的《Claude-Airlock-Complete-Guide.md》，在我的 macOS 电脑上从零端到端构建并验收「Claude Airlock（Claude 安全启动 v2.4）」原生 SwiftUI 应用及配套防护：

我的信息（留空项请在阶段 0 只读探测后向我确认）：
- 预期 Claude 出口 IP：<填写或留空由 Clash 经代理探测>
- 预期国家代码：<如 JP / US / SG>
- 最低声誉分阈值：<如 85>
- 是否配置 LuLu 防火墙：<是 / 否，推荐 是>

请严格遵守以下全局硬约束：
1. 零破坏与零隐私硬编码：绝不干扰运行中的 Claude/Clash/LuLu，不在测试中绑定 17897 或写入线上 ~/Library；源码与二进制必须 0 个人硬编码（0 个人 IP/订阅 URL/Token/用户名），个人配置仅以 POSIX 原子 0600 写入 ~/Library/Application Support/claude-guard/config.json。
2. Swift 6 CLI swiftc 约束：全工程仅使用 swiftc -O -parse-as-library 编译，严禁使用需要宏插件的声明，全部 UI 状态集中在 @MainActor GuardViewModel: ObservableObject 用 @Published 驱动；避免 macOS 26 已废弃的 Text + Text 拼接，保持 0 warning 0 error。
3. 100% 原创液态玻璃 Logo（严禁使用 Claude 官方星芒图标）：按文档第二章「Liquid Glass Aegis Gate」Prompt 生成 1024×1024 原图，用原生 SwiftUI RoundedRectangle(..., style: .continuous) 按 Apple HIG 824/1024 制作 Resources/AppIcon.icns 与 256×256 窗内 Resources/AppIconMark.png。
4. 完美复刻第三章 Aura Bento 液态玻璃双栏控制中心（912×638，左栏 296pt + 右舞台 615pt）：
   - 默认明亮模式（珠光瓷白），右上角内置 ☀|☾ 紧凑分段开关一键切换黑夜（深曜石）并同步 NSWindow.appearance 与 config.json；
   - 严格落实全部防裁切尺寸参数（非对称出口地址 146pt、第 06 项 maxWidth 310、终端路径 ~ 折叠、运行态多会话精简胶囊无逗号 PID、空闲隐藏安全关闭且运行态与主 CTA 隔 10pt 防误触）；
   - 设置面板采用 580×700 固定三区架构（固定顶底栏 + 四卡），支持多订阅白名单 allowedProfiles（向下兼容旧单订阅配置自动迁移）：从 Clash 已导入订阅列表直接多选（带「当前使用」/「已允许」标识、一键「刷新列表」与「显示/隐藏地址」小眼睛）并支持「手动添加订阅地址」追加多条自定义规则（默认 SecureField 密文保护），配套自研不失焦液态翡翠开关 AegisToggleSwitch 与陶瓷滑块终端选择器。
5. 完整落实第四章全部 9 个 Swift 源码模块的 Fail-Closed 9 重检测（含第 09 项纯 Swift 实读 LuLu preferences.plist 与 rules.plist，默认强制校验 disabled=false、passiveMode=false、allowLocalHost=false 与 Claude 规则完整无宽泛放行）、全端强制锁定（桌面端 Claude.app + ShipIt + ~/.local/share/claude/versions/* kqueue 监听自动补锁 + 常驻脱管进程查杀）、五层看门狗与两阶段原子断流、终端 Shell 护栏脚本（scripts/install-shell-guard.sh），以及内置 --self-test（36 场景）/ --test-fast-watchdog / --test-gate-cutoff / --test-lifecycle / --live-check 验收套件。
6. 视觉与功能双验收：
   - 跑通全部编译、签名校验与内置测试（0 failure）；
   - 用离屏 NSHostingView 2x 渲染 6 态脱敏截图（亮/暗就绪、多会话运行、黑夜拦截、亮/暗设置页）亲自看图核对零文字截断与零圆角裁切；
   - 按第五、六章协助我核对 Clash DNS 防泄露、主机 IPv6 收敛与 LuLu 6 组 11 条规则，全部确认后安装到 ~/Applications/Claude 安全启动.app。
```

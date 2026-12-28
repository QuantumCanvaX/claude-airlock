# Claude Airlock (Windows 版) — 完整操作指引

> **核心定位**：Claude Airlock（Claude护盾 · AEGIS GATE）是一款 **Fail-Closed（默认拦截）** 的 Windows 双层安全气闸。  
> 任何网络出口异常、订阅切换、DNS 泄露、IPv6 暴露、节点漂移或防火墙失效都会在启动前直接拦截，或在运行中毫秒级 TCP RST 断流并终止受管 Claude 进程树（**绝不关闭 Clash**）。

---

## 一、主界面布局导览

| 区域 | 组件 | 功能说明 |
| --- | --- | --- |
| **左侧控制栏** | 品牌与状态雷达环 | 显示当前通过项数（如 `9 OF 9`）、9 段式状态条与整体状态（`全绿就绪` / `已拦截防直连` / `门禁守护中`） |
| **左侧控制栏** | 双格遥测卡片 | 左格实时展示脱敏后的期望/实测出口 IP 与地区（如 `***.***.100.42 · JP (NRT)`）；右格展示固定落地节点与延迟 |
| **左侧控制栏** | 启动目标切换 | 在 **「Claude 桌面端」** 与 **「Claude Code 终端」** 之间一键切换；选终端时可点击下方路径栏调用系统对话框更改工作目录 |
| **左侧控制栏** | 双端强制锁定条 | 一键锁定 / 解锁原版 `Claude.exe` 与终端 `claude.exe` 的 NTFS 执行权限（无需管理员权限） |
| **左侧控制栏** | 底部操作坞 | **「安全打开」（`Ctrl+Enter`）**：仅当全部门禁通过时激活；会话运行中下方自动展开 **「安全关闭」** 按钮 |
| **右侧核验区** | 顶部工具栏 | **明亮 / 黑夜切换**、**「重检」（`Ctrl+R`）**、**打开日志（`claude-guard.log`）**、**设置面板（`Ctrl+,`）** |
| **右侧核验区** | 动态状态横幅 | 首次打开显示 2 步配置引导；运行中显示受管会话 PID 胶囊（支持单独 `✕` 关闭某一终端）；异常断流时显示红色警报原因 |
| **右侧核验区** | 01~09 门禁矩阵 | 点击任意行展开/收起详细实测数据与排障说明；失败项自动高亮并展示快捷修复按钮（如网页核验、人工放行、一键部署防火墙） |
| **底部状态条** | 门禁端口与全展开关 | 实时显示 `127.0.0.1:17897` 独占门禁状态与「展开/收起全部详情」 |

---

## 二、首次使用：30 秒 2 步完成配置

> 请先启动 **Clash Verge Rev** 或 **Mihomo Party**，切换到 **全局模式（Global）** 并选定你的固定海外落地节点。

### 第 1 步：一键读取当前代理出口 IP
1. 打开「Claude护盾」，点击顶部引导横幅的 **「立即配置 →」**（或按快捷键 **`Ctrl+,`**）。
2. 在 **「出口与声誉校验」** 卡片右上角点击 **「✨ 读取当前代理出口」**：
   - 程序会先确认 Clash 路由安全（若处于直连模式将**零发包拦截**），再经本地代理探测当前出口 IPv4 与国家代码；
   - 若实测出口归属受限地区（如 `CN / HK / MO / RU` 等），会自动拦截提醒更换节点；
   - 探测成功后自动填入「期望出口 IPv4」与「期望国家代码」。

### 第 2 步：多选勾选允许的 Clash 订阅白名单
1. 在 **「订阅白名单（支持多选）与代理策略」** 卡片中，程序已自动读取本机 Clash Verge Rev / Mihomo Party 的所有订阅：
   - 直接勾选允许使用的一个或多个主/备订阅（或点击 **「一键勾选当前」**）；
   - 如需添加未导入或备用的订阅，点击 **「+ 手动添加订阅地址」** 追加；
   - 默认所有订阅地址均做密文脱敏，可随时点右上角 **「👁 显示地址 / 🙈 隐藏地址」** 核对。
2. 在 **「终端启动偏好」** 选择你喜欢的终端（`自动` / `Windows Terminal` / `PowerShell 7` / `PowerShell` / `CMD`）。
3. 点击右下角 **「保存并重新检测」**，等待左侧雷达环全部变绿即可！

---

## 三、日常安全启动与多会话管理

### 1. 安全启动 Claude 桌面端
1. 左侧选择 **「Claude 桌面端」**；
2. 确认所有门禁项全绿后，点击 **「安全打开」**（或按 **`Ctrl+Enter`**）；
3. Airlock 将自动完成以下无竞态原子流程：
   - 独占绑定本机门禁中继 **`127.0.0.1:17897`**（启用 Windows `SO_EXCLUSIVEADDRUSE`，防本地端口劫持）；
   - 清理任何未受守护的残留 Electron 桌面进程（防止单实例复用脱管）；
   - 为受管会话解除 `Claude.exe` 锁并注入强制参数 `--proxy-server=http://127.0.0.1:17897`、`--proxy-bypass-list=<-loopback>` 与清洗后的代理环境变量；
   - 将进程加入 **Windows Job Object**（`KILL_ON_JOB_CLOSE`），并激活五层实时看门狗！
4. 当桌面端已在守护中时，再次点击 **「切到桌面端」** 可直接将其置顶到前台。

### 2. 并发启动多个 Claude Code 终端会话
1. 左侧切换到 **「Claude Code 终端」**；
2. 点击项目目录栏，通过系统文件夹选择器定位到目标代码仓库（例如 `D:\Workspace\my-app`）；
3. 点击 **「安全打开」**（已运行其他会话时按钮变为 **「再开一个终端」**），Airlock 会瞬时解锁 `claude.exe`、在新窗口打开终端并立即回锁；
4. 所有受管桌面端与多个项目终端**共享同一个 `127.0.0.1:17897` 门禁**，在右侧绿色守护横幅中可看到每个会话的文件夹名与 PID，点击单个胶囊上的 **`✕`** 可仅关闭该会话而不影响其他窗口。

### 3. 安全关闭
- 点击左下角 **「安全关闭」 / 「全部安全关闭 (N)」** 或直接关闭 Claude Airlock 主窗口：
  - 立即切断 `127.0.0.1:17897` 门禁；
  - 通过 Windows Job Object 干净终止所有受管 Claude 桌面端与终端进程树；
  - 自动重新锁定 `Claude.exe` 与 `claude.exe`；
  - **绝对不会关闭或修改你的 Clash 客户端**。

---

## 四、双端强制锁定（NTFS ACL）说明

- **为什么需要双端锁定？** 防止忘记开代理时习惯性双击桌面 Claude 图标或在终端敲 `claude` 导致瞬间直连暴露真实 IP。
- **Windows 实现原理**：对当前用户目录下的 `Claude.exe` 与 `claude.exe` / `claude.cmd` / `claude.ps1` 添加当前用户 SID 的 NTFS **`DENY FILE_EXECUTE`** 访问控制项（ACE），**完全无需管理员权限**。
- **手动临时解锁**：如需更新 Claude Desktop 或官方 CLI，点击左下角 **「双端已强制锁定 → 切换」** 临时解锁，更新完成后再次点击重新锁定即可。
- **关于 Microsoft Store (MSIX) 版 Claude**：WindowsApps 目录受系统 `TrustedInstaller` 保护，无法直接加 NTFS 锁；建议安装官方 `.exe` 安装版，或务必开启第 09 项 Windows 防火墙零直连规则作为内核级兜底。

---

## 五、九重门禁逐项排障手册

| 编号 | 检测项 | 常见失败原因与一键修复方法 |
| :---: | --- | --- |
| **01** | Clash 代理核心进程运行中 | 未启动 Clash 客户端，或核心服务崩溃。打开 Clash Verge Rev / Mihomo Party 确认内核运行正常（任务管理器可见 `verge-mihomo.exe` 或 `mihomo.exe`）。 |
| **02** | Clash 当前订阅匹配允许订阅 | Clash 切换到了非白名单订阅，或尚未配置白名单。按 `Ctrl+,` 打开设置勾选当前订阅，或在 Clash 中切回受信任订阅。 |
| **03** | 系统代理或 TUN 已开启 | Clash 的「系统代理」与「TUN 模式」同时处于关闭状态。在 Clash 主界面开启任意一项（推荐开启「系统代理」）。 |
| **04** | 出口 IP 严格等于期望 IP | ① 代理节点漂移导致实测出口变化；② Clash 节点网络超时。在 Clash 中核对节点并重检，若已更换新落地 IP 请在设置中重新「读取当前代理出口」。 |
| **05** | `ip.net.coffee` 声誉参考分 ≥ 85 | ① 节点 IP 声誉分低于阈值（硬拦截，需换纯净节点）；② 第三方接口临时 503/限流且无 24h 缓存时，点击行内 **「打开网页核验」** 人工确认后可点 **「我已核验，本次放行」**（仅本次生效）。 |
| **06** | Clash DNS 出口抽检未见受限地区 | ① 未启用 Clash DNS：载入 `scripts\clash-dns-override.js`；② DNS 监听端口 `53` 被 Windows ICS/Hyper-V 占用：将脚本改为 `listen: "127.0.0.1:1053"` 并重载；③ 上游 DNS 解析器落入受限地区：确认 `respect-rules: true` 且 `nameserver` 为海外 DoH。 |
| **07** | 本机无公网 IPv6 且核心 IPv6 关闭 | ① 本机网卡（如手机热点/宽带）获取到公网 IPv6：以管理员 PowerShell 执行 `Disable-NetAdapterBinding -Name '*' -ComponentID ms_tcpip6`；② Clash 核心 `ipv6: true`：启用 `scripts\clash-dns-override.js` 中的 `config.ipv6 = false`。 |
| **08** | Clash 全局模式与固定节点连通正常 | ① Clash 处于 `Rule` 或 `Direct` 模式：切回 **Global（全局）** 模式；② 选中了 `DIRECT` / `REJECT` 或 `URLTest`/`Fallback` 动态测速组：请手动选中具体固定落地节点；③ 延迟超阈值：在设置中调高延迟阈值或切换更快线路。 |
| **09** | Windows 防火墙零直连规则已激活 | Windows Defender 防火墙未启用或尚未部署 `ClaudeAirlock-ZeroDirect` 规则。点击行内 **「一键部署防火墙规则」**，或以管理员 PowerShell 运行 `scripts\setup-windows-firewall.ps1 -Action Install`。如暂不使用，可在设置中关闭第 09 项开关。 |

---

## 六、五层实时看门狗与异常断流恢复

当 Claude 受守护运行期间，以下五层防线并发执勤：
1. **WinINet 注册表事件监听（`RegNotifyChangeKeyValue`）**：系统代理被关闭或篡改的瞬间立即触发复查；
2. **Clash 核心进程句柄监听（`WaitForSingleObject`）**：`verge-mihomo.exe` / `mihomo.exe` 一旦退出毫秒级触发；
3. **Clash 订阅文件变更监控**：监听 `profiles.yaml` / `profile.yaml` 变更；
4. **250ms 零子进程本地快检 + 1500ms 失联硬熔断**：直连 Clash 命名管道或回环控制器核验模式、固定节点与系统代理，控制器卡死超 1.5s 按 Fail-Closed 强断；
5. **15s 同链路出口 IP 复查**：直接经 `127.0.0.1:17897` 门禁复测 `claude.ai/cdn-cgi/trace` 与 `anthropic.com/cdn-cgi/trace`。

**触发异常中断后的表现与恢复**：
- 门禁在微秒内对所有活跃连接发送 **TCP RST（`SO_LINGER=0`）** 断流，随后冻结并终止受管 Claude 进程树，同时弹出桌面右下角红色盾牌警报并在主界面横幅写明原因。
- 修复网络/代理问题后，点击右上角 **「重检」（`Ctrl+R`）**，确认全绿后即可重新安全启动。

---

## 七、CLI 命令行自测与只读审计

如需在命令行验证核心引擎与只读环境状态（Windows PowerShell / CMD 中可通过源码编译的控制台版或直接传参运行）：

```powershell
# 运行确定性 26 场景隔离自测（0 外网探测 / 0 线上写入）
.\ClaudeAirlock.exe --self-test

# 运行 250ms 零子进程看门狗与失联超时测试
.\ClaudeAirlock.exe --test-fast-watchdog

# 运行独占门禁、TCP RST 瞬时断流与端口释放租约测试
.\ClaudeAirlock.exe --test-gate-cutoff

# 运行多会话并发与全生命周期回收测试
.\ClaudeAirlock.exe --test-lifecycle

# 运行本地只读环境审计（0 外网发包 / 0 磁盘写入）
.\ClaudeAirlock.exe --live-check
```

> **提示**：查看详细脱敏运行日志，可直接点击界面右上角 📄 图标，或打开 `%LOCALAPPDATA%\ClaudeAirlock\logs\claude-guard.log`。

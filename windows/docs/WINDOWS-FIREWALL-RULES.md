# Windows Defender 防火墙（WFP）— Claude 零直连完整配置规格

> 配合 **「Claude护盾（AEGIS GATE for Windows）」** 构成双层防线：  
> - **第一层（应用层气闸）**：启动前 9 项 Fail-Closed 核验 + `127.0.0.1:17897` 独占门禁 + NTFS 双端锁 + 五层实时看门狗；  
> - **第二层（Windows 内核 WFP 出站防火墙）**：无需任何第三方软件，直接利用 Windows 10/11 原生 **Windows Filtering Platform（MpsSvc / BFE）** 在操作系统内核封死一切绕过门禁的外网直连与静默更新偷跑。

---

## 一、为什么 Windows 防火墙规则写法与 macOS LuLu 不同？（必读原理）

| 维度 | macOS LuLu 防火墙 | Windows Defender 防火墙（WFP） |
| --- | --- | --- |
| 规则冲突优先级 | 精确端口规则（`Allow 127.0.0.1:17897`）优先于通配（`Block *:*`） | **`Block`（阻止）规则永远优先于 `Allow`（允许）规则** |
| 错误写法 ⚠️ | — | 若同时建 `Allow 127.0.0.1:17897` + `Block Any`，`Block Any` 会连 `17897` 一并封死！ |
| **正确零直连写法 ✅** | `Allow 127.0.0.1:17897` + `Block *:*` | **反选范围拦截（Complement Range Block）**：<br>1. 拦截**所有非回环 IPv4 与 IPv6 远端地址**；<br>2. （零信任模式）再拦截 `127.0.0.1` 的 **`1-17896` 与 `17898-65535`** 端口 → **内核仅放行 `127.0.0.1:17897`！** |

---

## 二、一键部署 / 核验 / 移除命令

所有规则统一归入 Windows 防火墙规则组 **`ClaudeAirlock-ZeroDirect`**，便于随时审计或一键清除。

### 1. 一键部署（推荐 · 零信任模式，默认启用 17897 端口围栏）
右键点击 **「开始 → 终端（管理员）」** 或 **「以管理员身份运行 PowerShell」**：
```powershell
powershell -ExecutionPolicy Bypass -File ".\scripts\setup-windows-firewall.ps1" -Action Install
```

### 2. 宽松回环模式（类似 macOS LuLu `Allow Localhost = True`）
仅在内核 100% 封死 Claude 的所有公网/局域网外网直连，不对 `127.0.0.1` 其余端口设限（适用于需要 Claude 连接本机其他本地 MCP HTTP 服务端口的场景）：
```powershell
powershell -ExecutionPolicy Bypass -File ".\scripts\setup-windows-firewall.ps1" -Action Install -RelaxLocalhost
```

### 3. 查看当前规则状态与本机路径诊断（无需管理员权限）
```powershell
# 查看本机扫描到的全部 Claude Desktop / Update.exe / CLI 路径
powershell -ExecutionPolicy Bypass -File ".\scripts\print-firewall-paths.ps1"

# 查看当前防火墙配置集与 ClaudeAirlock-ZeroDirect 规则列表
powershell -ExecutionPolicy Bypass -File ".\scripts\setup-windows-firewall.ps1" -Action Status
```

### 4. 一键彻底移除全部规则（需要管理员权限）
```powershell
powershell -ExecutionPolicy Bypass -File ".\scripts\setup-windows-firewall.ps1" -Action Remove
```

---

## 三、规则矩阵规格明细（`ClaudeAirlock-ZeroDirect`）

脚本会自动扫描本机全部已安装的 Claude 二进制路径，并为每个目标自动创建对应规则：

| 规则类别 | 目标程序（自动发现） | 方向 | 动作 | 远端地址 / 端口范围 | 安全防线作用 |
| --- | --- | :---: | :---: | --- | --- |
| **规则 A：非回环全封堵** | `%LOCALAPPDATA%\AnthropicClaude\app-*\Claude.exe`<br>`%LOCALAPPDATA%\AnthropicClaude\Claude.exe`<br>`%LOCALAPPDATA%\Programs\Claude\Claude.exe`<br>`%USERPROFILE%\.local\bin\claude.exe`<br>`%USERPROFILE%\.local\share\claude\versions\*\claude.exe`<br>`%APPDATA%\Claude\claude-code\*\claude.exe` | Outbound | **Block** | IPv4: `0.0.0.0-126.255.255.255`, `128.0.0.0-255.255.255.255`<br>IPv6: `::/128`, `::2-ffff:ffff:ffff:ffff:ffff:ffff:ffff:ffff` | 内核层 **100% 封死一切直连公网/局域网 IPv4 与 IPv6 流量** |
| **规则 B：17897 本地端口围栏** *(默认开启)* | 同上全部 `Claude.exe` 与 `claude.exe` | Outbound | **Block** | TCP `127.0.0.1` 端口 `1-17896` 与 `17898-65535` | 禁止 Claude 绕过 Airlock 门禁直接连接 Clash `127.0.0.1:7897`，**唯一出口为 `127.0.0.1:17897`** |
| **规则 C：静默更新器全封堵** | `%LOCALAPPDATA%\AnthropicClaude\Update.exe` | Outbound | **Block** | `Any`（全部地址与端口） | 阻止 Squirrel 自动静默更新覆写 `Claude.exe` 导致版本号变化与 NTFS 锁失效 |

---

## 四、第 09 项自动核验机制（无需管理员即可检测）

Claude Airlock 主程序以**普通非管理员权限**运行，第 09 项检测与后台 250ms 快速看门狗通过纯只读 Win32 API 完成核验（零子进程、零 UAC 弹窗）：
1. 通过 `OpenSCManagerW(SC_MANAGER_CONNECT)` 核验 **`MpsSvc`**（Windows Defender Firewall）与 **`BFE`**（Base Filtering Engine）服务处于 `SERVICE_RUNNING`；
2. 只读检查注册表 `HKLM\SYSTEM\CurrentControlSet\Services\SharedAccess\Parameters\FirewallPolicy\{DomainProfile,StandardProfile,PublicProfile}\EnableFirewall == 1`；
3. 只读扫描 `HKLM\SYSTEM\CurrentControlSet\Services\SharedAccess\Parameters\FirewallPolicy\FirewallRules`，确认至少存在有效的 `ClaudeAirlock-ZeroDirect` 启用态出站 `Block` 规则。

---

## 五、已知边界与更新维护提醒

1. **Claude Desktop / CLI 升级版本后**：由于 Squirrel 桌面端目录带有版本号（如 `app-1.2.3\Claude.exe`），手动更新 Claude 后请重新运行一次 `setup-windows-firewall.ps1 -Action Install`，脚本会自动清理旧规则并为新版本路径建规。
2. **WSL2 / 虚拟机 / 独立第三方 MCP 进程**：运行在 WSL2 虚拟子网内或独立 `node.exe`/`python.exe` 进程发起的外联不命中 `Claude.exe` 规则，其出站依赖 Clash TUN 全局模式与系统代理兜底。
3. **第三方安全软件接管防火墙**：若本机安装了 360 / 火绒 / 卡巴斯基等替代 Windows Defender 防火墙的套件，可能关闭 `MpsSvc` 或接管规则；请保留 Windows Defender 防火墙在线，或在 Claude Airlock 设置中关闭第 09 项改为在对应安全软件中手动配置同规格出站规则。

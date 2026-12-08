# Windows Defender 防火墙（WFP）— Claude 外网零直连配置规格

> ⚠️ **重要前提（关于 `127.0.0.1:7897` 本地回环隔离）**  
> Windows Defender 防火墙（`MpsSvc` / `New-NetFirewallRule`）**可以可靠封死所有公网/局域网外网直连**，但对 **Win32 进程间的本地回环流量（`127.0.0.1` / `::1`）常规规则经常被绕过**，且不支持 `*` 路径通配符。  
> 如果你需要与 macOS LuLu（`allowLocalHost = false`）同等级别的**内核级 `7897` 端口拦截**，强烈建议直接使用开源 **Fort Firewall**，详见 [**`docs/FORT-FIREWALL-RULES.md`**](FORT-FIREWALL-RULES.md)。

---

## 一、为什么 Windows Defender 规则写法与 macOS LuLu 不同？

| 维度 | macOS LuLu 防火墙 | Windows Defender 防火墙（`MpsSvc`） |
| --- | --- | --- |
| 规则冲突优先级 | 精确端口规则（`Allow 127.0.0.1:17897`）优先于通配（`Block *:*`） | **`Block`（阻止）规则永远优先于 `Allow`（允许）规则** |
| 错误写法 ⚠️ | — | 若同时建 `Allow 127.0.0.1:17897` + `Block Any`，`Block Any` 会连 `17897` 一并封死 |
| **外网拦截写法 ✅** | `Allow 127.0.0.1:17897` + `Block *:*` | **反选范围拦截（Complement Range Block）**：封堵所有非回环 IPv4 与 IPv6 远端地址 |
| **本地回环 `7897` 拦截** | 关闭 `Allow Localhost` 即可真拦 | 常规出站规则通常绕过回环，**建议用 Fort Firewall 或 simplewall** |

---

## 二、一键部署 / 核验 / 移除命令

配套脚本位于 [`configs/windows/`](../configs/windows/)，所有规则统一归入防火墙规则组 **`ClaudeAirlock-ZeroDirect`**，便于随时审计或一键清除。

### 1. 一键部署（需管理员 PowerShell）
```powershell
powershell -ExecutionPolicy Bypass -File ".\configs\windows\setup-windows-firewall.ps1" -Action Install
```

### 2. 仅封外网模式（不写回环端口规则）
```powershell
powershell -ExecutionPolicy Bypass -File ".\configs\windows\setup-windows-firewall.ps1" -Action Install -RelaxLocalhost
```

### 3. 查看本机路径诊断与当前规则状态（无需管理员权限）
```powershell
# 扫描本机全部 Claude Desktop / Update.exe / CLI / IDE 扩展 / Clash 路径
powershell -ExecutionPolicy Bypass -File ".\configs\windows\print-firewall-paths.ps1"

# 查看当前防火墙配置集与 ClaudeAirlock-ZeroDirect 规则列表
powershell -ExecutionPolicy Bypass -File ".\configs\windows\setup-windows-firewall.ps1" -Action Status
```

### 4. 一键彻底移除全部规则（需管理员权限）
```powershell
powershell -ExecutionPolicy Bypass -File ".\configs\windows\setup-windows-firewall.ps1" -Action Remove
```

---

## 三、规则矩阵规格明细（`ClaudeAirlock-ZeroDirect`）

| 规则类别 | 目标程序（自动发现） | 方向 | 动作 | 远端地址 / 端口范围 | 作用 |
| --- | --- | :---: | :---: | --- | --- |
| **规则 A：非回环全封堵** | `%LOCALAPPDATA%\AnthropicClaude\app-*\Claude.exe`<br>`%LOCALAPPDATA%\AnthropicClaude\Claude.exe`<br>`%LOCALAPPDATA%\Programs\Claude\Claude.exe`<br>`%USERPROFILE%\.local\bin\claude.exe`<br>`%USERPROFILE%\.local\share\claude\versions\*\claude.exe`<br>`%APPDATA%\Claude\claude-code\*\claude.exe`<br>VS Code / Cursor / Antigravity 扩展内置 `claude.exe` | Outbound | **Block** | IPv4: `0.0.0.0-126.255.255.255`, `128.0.0.0-255.255.255.255`<br>IPv6: `::/128`, `::2-ffff:ffff:ffff:ffff:ffff:ffff:ffff:ffff` | 内核层封死一切直连公网/局域网 IPv4 与 IPv6 流量 |
| **规则 B：本地端口围栏** *(尽力而为)* | 同上全部 `Claude.exe` 与 `claude.exe` | Outbound | **Block** | TCP `127.0.0.1`、`::1` 端口 `1-17896` 与 `17898-65535` | 附加本地端口限制（**请务必实测**，如未拦住 `7897` 请改用 Fort Firewall） |
| **规则 C：静默更新器全封堵** | `%LOCALAPPDATA%\AnthropicClaude\Update.exe`<br>`%LOCALAPPDATA%\AnthropicClaude\app-*\Squirrel.exe` | Outbound | **Block** | `Any`（全部地址与端口） | 阻止 Squirrel 自动静默更新覆写可执行文件 |

---

## 四、已知边界与维护提醒

1. **升级 Claude 版本后**：Squirrel 桌面端与 CLI 目录带有版本号（如 `app-1.2.3\Claude.exe`），手动更新后请重新执行一次 `setup-windows-firewall.ps1 -Action Install`。
2. **Microsoft Store MSIX 版**：商店版位于受保护目录，建议改用官网 `.exe` 安装包。
3. **WSL2 / 虚拟机 / 独立 MCP / npm `node.exe`**：不命中 `Claude.exe` / `claude.exe` 路径规则，建议 CLI 改用官方原生 `claude.exe` 并配合 Clash TUN 模式兜底。
4. **第三方安全软件冲突**：若本机安装了 360 / 火绒 / 卡巴斯基等接管防火墙的套件，可能关闭 `MpsSvc` 导致规则失效。

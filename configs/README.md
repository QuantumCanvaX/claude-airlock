# 跨平台脱敏配置包（macOS / Windows / Clash）

本目录收录 **Claude护盾（Claude Airlock）** 在 macOS 与 Windows 上的**全套脱敏配置模板、防火墙规则导出与 Clash 防 DNS 泄露脚本**，可直接分享给团队成员或交给 AI 助手辅助部署。

> **隐私与脱敏声明**：以下全部文件均已彻底清除本机用户名、真实出口 IP、订阅地址/Token/UID、订阅服务商名称、企业内网/个人域名及无关软件规则。示例 IP 均采用 RFC 5737 文档测试段（`198.51.100.x`），示例域名均采用 `example.com`。

## 目录清单

| 平台 | 文件 | 说明 |
| --- | --- | --- |
| **macOS** | [`macos/config.example.json`](macos/config.example.json) | `Claude护盾` 配置模板（实际路径：`~/Library/Application Support/claude-guard/config.json`，权限 `0600`） |
| **macOS** | [`macos/lulu-claude-rules-export.json`](macos/lulu-claude-rules-export.json) | LuLu 4.5+ 脱敏规则导出（含全局偏好 `allowLocalHost=false`、G0~G6 规则及 Windows 等价路径映射） |
| **macOS** | [`../docs/LULU-RULES.md`](../docs/LULU-RULES.md) | LuLu 4.5+ 完整 6 组 11 条逐条照抄手册 |
| **macOS** | [`../scripts/print-lulu-paths.sh`](../scripts/print-lulu-paths.sh) | 只读探测本机真实路径并打印 LuLu 规则 |
| **macOS** | [`../scripts/install-shell-guard.sh`](../scripts/install-shell-guard.sh) | 幂等注入 `~/.zshrc` 的 `claude()` 防裸连 `7897` 护栏 |
| **Windows** | [`windows/config.example.json`](windows/config.example.json) | Windows 版配置模板（标准版：`%LOCALAPPDATA%\ClaudeAirlock\config.json`；绿色版：`.\data\config.json`） |
| **Windows** | [`../docs/FORT-FIREWALL-RULES.md`](../docs/FORT-FIREWALL-RULES.md) | **推荐**：Fort Firewall 1:1 复刻 LuLu（含严格 `127.0.0.1:7897` 回环拦截 + 3 步验收 + AI 配置提示词） |
| **Windows** | [`../docs/WINDOWS-FIREWALL-RULES.md`](../docs/WINDOWS-FIREWALL-RULES.md) | Windows Defender 防火墙（WFP）外网零直连规格与回环限制说明 |
| **Windows** | [`windows/print-firewall-paths.ps1`](windows/print-firewall-paths.ps1) | 只读探测本机 Claude Desktop / `Update.exe` / CLI / IDE 扩展 / Clash 真实路径 |
| **Windows** | [`windows/setup-windows-firewall.ps1`](windows/setup-windows-firewall.ps1) | 一键部署/查询/移除 Windows Defender 出站拦截规则（组名 `ClaudeAirlock-ZeroDirect`） |
| **通用 Clash** | [`../scripts/clash-dns-override.js`](../scripts/clash-dns-override.js) | **极简版**全局扩展脚本：仅加固 DNS 防泄露（`127.0.0.1:53` + `respect-rules: true` + `ipv6: false`），不改策略组 |
| **通用 Clash** | [`clash/clash-single-group-override.js`](clash/clash-single-group-override.js) | **进阶版**全局扩展脚本：单一「节点选择」代理组 + 连接优化 + 严格防 DNS 泄露 + 通用国内直连规则 |

## 快速使用建议

- **首次配置 `config.json`**：推荐直接在应用内按 `⌘,`（Windows 按 `Ctrl+,`）通过界面「读取当前代理出口」与可视化多选订阅自动生成，**不要将包含真实订阅链接或出口 IP 的 `config.json` 提交到任何仓库**。
- **macOS 防火墙**：配合 **LuLu 4.5+**，先给 `Claude护盾.app` 放行 `127.0.0.1:*`，再关闭 `Allow Localhost`。
- **Windows 防火墙**：
  - 只需封外网直连 → 可直接管理员运行 [`windows/setup-windows-firewall.ps1`](windows/setup-windows-firewall.ps1)。
  - **要和 macOS LuLu 一样真正在内核层封死 `127.0.0.1:7897`（防绕过门禁偷连 Clash）** → 强烈建议使用开源 **Fort Firewall**，直接把 [`../docs/FORT-FIREWALL-RULES.md`](../docs/FORT-FIREWALL-RULES.md) 和 [`macos/lulu-claude-rules-export.json`](macos/lulu-claude-rules-export.json) 交给同事或 AI 助手按文末提示词配置并验收。

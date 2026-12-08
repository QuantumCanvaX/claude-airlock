import Darwin
import Foundation

enum OutboundGateEvaluator {
    static func evaluateBusinessRoute(env: ClashEnvironment, config: GuardConfig) -> OutboundGateDecision {
        guard env.coreRunning else {
            return .blocked(reason: "Clash 核心未运行")
        }
        if let unsafe = env.unsafeEndpointReason {
            return .blocked(reason: unsafe)
        }
        guard let mode = env.mode, !mode.isEmpty else {
            return .blocked(reason: "无法读取 Clash 运行模式 (mode == nil)")
        }
        if mode == "direct" {
            return .blocked(reason: "当前 Clash 处于直连模式（direct），流量不会走代理节点")
        }
        if config.requireGlobalMode && mode != "global" {
            return .blocked(reason: "当前要求全局模式（global），实际为 \(mode)，存在业务域名分流直连风险")
        }

        switch env.businessRouteStatus {
        case .verified(let leafNode, _, _):
            guard !leafNode.isEmpty else {
                return .blocked(reason: "未能从 Clash 控制接口读取当前命中节点 (selectedNode == nil)")
            }
            let upper = leafNode.uppercased()
            if upper == "DIRECT" || upper == "REJECT" || CheckEngine.nonLeafNodeTypes.contains(env.selectedNodeType ?? "") {
                return .blocked(reason: "当前选中项不是具体固定节点：\(leafNode) (\(env.selectedNodeType ?? "非固定节点"))")
            }
            if !env.subscriptionProxyNames.isEmpty && !env.subscriptionProxyNames.contains(leafNode) {
                return .blocked(reason: "选中节点「\(leafNode)」不在当前订阅的节点列表中")
            }
            return .allowed(leafNode: leafNode)

        case .unverified(let reason):
            return .blocked(reason: reason)

        case .denied(let reason):
            return .blocked(reason: reason)
        }
    }

    static func evaluateDestinationRoute(host: String, env: ClashEnvironment, config: GuardConfig) -> DestinationGateDecision {
        guard env.coreRunning else {
            return .blocked(host: host, reason: "Clash 核心未运行")
        }
        if let unsafe = env.unsafeEndpointReason {
            return .blocked(host: host, reason: unsafe)
        }
        guard let mode = env.mode, !mode.isEmpty else {
            return .blocked(host: host, reason: "无法读取 Clash 运行模式 (mode == nil)")
        }
        if mode == "direct" {
            return .blocked(host: host, reason: "Clash 处于直连模式 (direct)")
        }
        if config.requireGlobalMode && mode != "global" {
            return .blocked(host: host, reason: "当前要求全局模式（global），实际为 \(mode)")
        }
        // Explicitly require the host key to exist in env.destinationRoutes (fail-closed if missing!)
        guard let routeStatus = env.destinationRoutes[host] else {
            return .blocked(host: host, reason: "目标主机 \(host) 缺失显式路由记录（fail-closed）")
        }
        switch routeStatus {
        case .verified(let leafNode, _, _):
            let upper = leafNode.uppercased()
            if leafNode.isEmpty || upper == "DIRECT" || upper == "REJECT" {
                return .blocked(host: host, reason: "目标主机 \(host) 命中非固定代理节点：\(leafNode)")
            }
            return .allowed(host: host, leafNode: leafNode)
        case .unverified(let reason):
            return .blocked(host: host, reason: "\(host) 路由未验证：\(reason)")
        case .denied(let reason):
            return .blocked(host: host, reason: "\(host) 路由被拒：\(reason)")
        }
    }
}

enum CheckEngine {
    static let restrictedCountries: Set<String> = ["CN", "HK", "MO", "RU", "BY", "KP", "IR", "CU", "SY"]
    static let nonLeafNodeTypes: Set<String> = ["Direct", "Reject", "RejectDrop", "Compatible", "Pass", "URLTest", "Fallback", "LoadBalance", "Selector"]

    /// Runs all security checks sequentially, invoking `onUpdate` after each check starts & finishes.
    static func runAllChecks(
        config: GuardConfig,
        overrides: TestOverrides = TestOverrides(),
        dependencies: CheckDependencies = .live,
        onEnvironmentDetected: @escaping (ClashEnvironment) -> Void,
        onItemUpdate: @escaping (CheckItem) -> Void
    ) -> (env: ClashEnvironment, items: [CheckItem]) {
        let effectiveExpectedIP = overrides.overrideExpectedIP ?? config.expectedIP
        var effectiveConfig = config
        effectiveConfig.expectedIP = effectiveExpectedIP

        var items = CheckItem.initialChecklist(config: effectiveConfig)
        let env = dependencies.detectEnvironment(overrides)
        onEnvironmentDetected(env)

        GuardLogger.shared.info("开始执行 \(items.count) 项安全检测 | 客户端=\(env.clientType.rawValue) 端口=\(env.proxyPort) 控制器=\(env.controller.displayDescription)")

        func update(_ idx: Int, _ transform: (inout CheckItem) -> Void) {
            transform(&items[idx])
            onItemUpdate(items[idx])
        }

        // 1. Clash core process running
        update(0) { $0.status = .running; $0.detail = "正在检测代理核心进程..." }
        let r1 = check1_ClashCore(env: env)
        update(0) { $0 = r1 }
        logResult(r1)

        // 2. Subscription match
        update(1) { $0.status = .running; $0.detail = "正在核对当前订阅配置..." }
        let r2 = check2_Subscription(env: env, config: effectiveConfig)
        update(1) { $0 = r2 }
        logResult(r2)

        // 3. System proxy / TUN status
        update(2) { $0.status = .running; $0.detail = "正在检查系统代理与 TUN 状态..." }
        let r3 = check3_SystemProxyOrTUN(env: env, dependencies: dependencies)
        update(2) { $0 = r3 }
        logResult(r3)

        // 4. Exit IP strictly equals expectedIP (via Clash proxy ONLY, per-host gated)
        update(3) { $0.status = .running; $0.detail = "正在经本地代理校验出口 IP..." }
        let (r4, observedClaudeIP, traceLatencyMs) = check4_ExitIP(
            env: env,
            config: effectiveConfig,
            overrides: overrides,
            dependencies: dependencies
        )
        update(3) { $0 = r4 }
        logResult(r4)

        // 5. ip.net.coffee score >= minScore (per-host gated BEFORE 24h local cache fallback)
        update(4) { $0.status = .running; $0.detail = "正在查询 ip.net.coffee 参考分..." }
        let r5 = check5_NetCoffeeScore(
            env: env,
            config: effectiveConfig,
            observedIP: observedClaudeIP,
            exitIPPassed: (r4.status == .passed),
            overrides: overrides,
            dependencies: dependencies
        )
        update(4) { $0 = r5 }
        logResult(r5)

        // 6. DNS leak check (per-host gated for each geo fallback host)
        update(5) { $0.status = .running; $0.detail = "正在检测 DNS 出口与泄漏..." }
        let r6 = check6_DNSLeak(
            env: env,
            config: effectiveConfig,
            overrides: overrides,
            dependencies: dependencies
        )
        update(5) { $0 = r6 }
        logResult(r6)

        // 7. IPv6 leak check (strict coreIPv6 == false, skips direct public probe by default)
        update(6) { $0.status = .running; $0.detail = "正在检测 IPv6 网卡与核心配置..." }
        let r7 = check7_IPv6Leak(
            env: env,
            config: effectiveConfig,
            overrides: overrides,
            dependencies: dependencies
        )
        update(6) { $0 = r7 }
        logResult(r7)

        // 8. Selected node & connectivity & latency (unified OutboundGateEvaluator criteria)
        update(7) { $0.status = .running; $0.detail = "正在核对当前代理节点与延迟..." }
        let r8 = check8_SelectedNode(
            env: env,
            config: effectiveConfig,
            observedIP: observedClaudeIP,
            traceLatencyMs: traceLatencyMs
        )
        update(7) { $0 = r8 }
        logResult(r8)

        // 9. LuLu kernel firewall check (when enabled)
        if effectiveConfig.requireLuLu && items.count > 8 {
            update(8) { $0.status = .running; $0.detail = "正在实读 LuLu 内核扩展、偏好开关与出站规则表..." }
            let r9 = check9_LuLuFirewall(env: env, config: effectiveConfig, overrides: overrides, dependencies: dependencies)
            update(8) { $0 = r9 }
            logResult(r9)
        }

        let passedCount = items.filter { $0.status == .passed }.count
        GuardLogger.shared.info("全部检测结束：通过 \(passedCount)/\(items.count)")
        return (env, items)
    }

    /// Fast local watchdog check (zero external network traffic), sharing unified route/node criteria with #8 and 250ms hot path.
    static func runFastLocalWatchdog(
        config: GuardConfig,
        expectedNode: String? = nil,
        overrides: TestOverrides = TestOverrides(),
        dependencies: CheckDependencies = .live
    ) -> (ok: Bool, reason: String?) {
        let env = dependencies.detectEnvironment(overrides)
        guard env.coreRunning else {
            return (false, "Clash 核心进程已停止运行")
        }

        guard dependencies.isTCPPortOpen("127.0.0.1", env.proxyPort, MonotonicDeadline(timeoutMs: 800)) else {
            return (false, "本地代理端口 127.0.0.1:\(env.proxyPort) 已关闭或不可达")
        }

        let scutil = dependencies.readScutilProxy()
        let proxyInfo = parseScutilProxy(scutil.stdout)
        let sysProxyOK = proxyInfo.httpEnable && proxyInfo.httpsEnable
            && proxyInfo.httpHost == "127.0.0.1" && proxyInfo.httpsHost == "127.0.0.1"
            && proxyInfo.httpPort == env.proxyPort && proxyInfo.httpsPort == env.proxyPort

        let ifconfig = dependencies.readIfconfig()
        let tunUp = env.tunEnabled || ifconfig.stdout.contains("198.18.0.1")

        if !sysProxyOK && !tunUp {
            return (false, "检测到系统代理与虚拟网卡（TUN）均已关闭，为防流量直连偷跑已立即终止 Claude")
        }

        // Verify subscription hasn't switched
        let subEval = evaluateSubscription(env: env, config: config)
        if subEval.hasRule && !subEval.ok {
            let curLabel = (env.currentProfileName?.isEmpty == false ? env.currentProfileName! : (env.currentProfileUID ?? "未知"))
            return (false, "检测到 Clash 订阅已切换或不匹配：\(curLabel)")
        }

        // Unified route & node evaluation (rejects mode == nil, selectedNode == nil, direct, rule split, dynamic groups)
        switch OutboundGateEvaluator.evaluateBusinessRoute(env: env, config: config) {
        case .blocked(let reason):
            return (false, reason)
        case .allowed(let leafNode):
            if let expectedNode, !expectedNode.isEmpty, leafNode != expectedNode {
                return (false, "检测到 Clash 节点已从「\(expectedNode)」切换为「\(leafNode)」")
            }
        }

        if config.requireLuLu {
            if !env.luluExtensionRunning {
                return (false, "检测到 LuLu 网络扩展未运行，已触发异常终止")
            }
            if !env.luluAppRunning {
                return (false, "检测到 LuLu 主程序已关闭，已触发异常终止（请重新打开 LuLu）")
            }
            let luluPrefs = dependencies.readLuLuAuditSnapshot(false)
            let prefEval = evaluateLuLuPreferences(luluPrefs, config: config)
            if !prefEval.ok {
                return (false, "检测到 LuLu 配置异常：\(prefEval.reason)")
            }
        }

        return (true, nil)
    }

    /// Network watchdog check run every 15s while Claude is active.
    /// Carries `EpochCancellationToken` & `LocalGateProxy` so every primary, backup, and retry request
    /// passes through the atomic spawn-permit state machine.
    static func runWatchdogProbe(
        config: GuardConfig,
        expectedNode: String? = nil,
        probeProxyPort: Int? = nil,
        overrides: TestOverrides = TestOverrides(),
        token: EpochCancellationToken? = nil,
        gate: LocalGateProxy? = nil,
        dependencies: CheckDependencies = .live,
        beforeLockBarrier: (() -> Void)? = nil,
        onBetweenRetryBarrier: (() -> Void)? = nil,
        skipLocalFastCheck: Bool = false
    ) -> (ok: Bool, ip: String?, reason: String?) {
        if token?.isRevoked == true {
            return (false, nil, "探针代次已撤销")
        }

        var activePort = probeProxyPort ?? 7897
        if !skipLocalFastCheck {
            let fast = runFastLocalWatchdog(
                config: config,
                expectedNode: expectedNode,
                overrides: overrides,
                dependencies: dependencies
            )
            guard fast.ok else {
                return (false, nil, fast.reason)
            }
            if probeProxyPort == nil {
                activePort = dependencies.detectEnvironment(overrides).proxyPort
            }
        }

        if token?.isRevoked == true {
            return (false, nil, "探针代次已撤销")
        }

        if let forced = overrides.overrideExitIP {
            if forced != config.expectedIP {
                return (false, forced, "出口 IP 异常变更：实测 \(forced)，要求 \(config.expectedIP)")
            }
            return (true, forced, nil)
        }

        let scheme = dependencies.probeAllowHTTP ? "http" : "https"
        let traceRes = dependencies.curlViaProxy(
            "\(scheme)://claude.ai/cdn-cgi/trace",
            activePort,
            8,
            dependencies.probeAllowHTTP,
            2,
            token,
            gate,
            beforeLockBarrier,
            onBetweenRetryBarrier
        )
        if token?.isRevoked == true || traceRes.exitCode == -4 {
            return (false, nil, "探针代次已撤销")
        }
        guard traceRes.exitCode == 0, let parsed = parseCloudflareTrace(traceRes.stdout) else {
            return (false, nil, "经代理端口 :\(activePort) 探测 claude.ai 失败（curl 退出码 \(traceRes.exitCode)）")
        }
        if parsed.ip != config.expectedIP {
            return (false, parsed.ip, "Claude 出口 IP 变更：实测 \(parsed.ip)，要求 \(config.expectedIP)")
        }
        if !config.expectedCountry.isEmpty && parsed.country.uppercased() != config.expectedCountry.uppercased() {
            return (false, parsed.ip, "Claude 出口地区异常：实测 \(parsed.country)，要求 \(config.expectedCountry)")
        }

        if token?.isRevoked == true {
            return (false, nil, "探针代次已撤销")
        }

        let anthRes = dependencies.curlViaProxy(
            "\(scheme)://anthropic.com/cdn-cgi/trace",
            activePort,
            8,
            dependencies.probeAllowHTTP,
            1,
            token,
            gate,
            nil,
            nil
        )
        if token?.isRevoked == true || anthRes.exitCode == -4 {
            return (false, nil, "探针代次已撤销")
        }
        if anthRes.exitCode == 0, let anthParsed = parseCloudflareTrace(anthRes.stdout), anthParsed.ip != config.expectedIP {
            return (false, anthParsed.ip, "anthropic.com 出口 IP 不一致：实测 \(anthParsed.ip)，要求 \(config.expectedIP)")
        }
        return (true, parsed.ip, nil)
    }

    // MARK: - Individual Checks

    private static func check1_ClashCore(env: ClashEnvironment) -> CheckItem {
        let start = Date()
        var item = CheckItem(id: 1, title: "Clash 代理核心进程运行中")
        if env.coreRunning, let pid = env.corePid {
            item.status = .passed
            item.measuredValue = "\(env.coreProcessName) (PID \(pid))"
            item.detail = "\(env.clientType.rawValue) 代理核心正在运行"
        } else if env.guiRunning {
            item.status = .failed
            item.measuredValue = "仅界面进程，核心未运行"
            item.detail = "检测到客户端界面，但代理核心进程（mihomo/verge-mihomo）未启动"
        } else {
            item.status = .failed
            item.measuredValue = "未运行"
            item.detail = "未检测到 Clash 代理核心进程，请先启动 \(env.clientType == .unknown ? "Clash 客户端" : env.clientType.rawValue)"
        }
        item.elapsedMs = Int(Date().timeIntervalSince(start) * 1000)
        return item
    }

    static func normalizeSubscriptionURL(_ raw: String) -> String {
        let trimmed = raw.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !trimmed.isEmpty else { return "" }
        if var comps = URLComponents(string: trimmed), let host = comps.host, !host.isEmpty {
            comps.scheme = comps.scheme?.lowercased()
            comps.host = host.lowercased()
            while comps.path.count > 1 && comps.path.hasSuffix("/") {
                comps.path.removeLast()
            }
            return comps.string ?? trimmed
        }
        var out = trimmed
        while out.count > 1 && out.hasSuffix("/") {
            out.removeLast()
        }
        return out
    }

    static func maskSubscriptionURL(_ raw: String) -> String {
        let trimmed = raw.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !trimmed.isEmpty else { return "" }
        if let comps = URLComponents(string: trimmed), let host = comps.host, !host.isEmpty {
            let scheme = (comps.scheme ?? "http").lowercased()
            let maskedHost = IPMasker.maskPublicIPs(host)
            let portPart = comps.port.map { ":\($0)" } ?? ""
            let path = comps.path
            let maskedPath: String
            if path.isEmpty || path == "/" {
                maskedPath = (comps.query != nil) ? "/?***" : ""
            } else {
                let seg = path.trimmingCharacters(in: CharacterSet(charactersIn: "/"))
                let prefix = seg.count > 4 ? String(seg.prefix(4)) : ""
                maskedPath = "/\(prefix)***"
            }
            return "\(scheme)://\(maskedHost)\(portPart)\(maskedPath)"
        }
        return GuardLogger.sanitize(IPMasker.maskPublicIPs(trimmed))
    }

    private static func evaluateSingleSubscriptionRule(
        env: ClashEnvironment,
        rule: AllowedSubscriptionProfile
    ) -> (ok: Bool, matchKind: String, matchedDisplay: String, singleDetail: String) {
        let curUID = env.currentProfileUID ?? ""
        let curName = env.currentProfileName ?? ""
        let curHost = (env.currentProfileHost ?? "").lowercased()
        let curURL = normalizeSubscriptionURL(env.currentProfileURL ?? "")

        let expectedURL = normalizeSubscriptionURL(rule.url)
        let expectedHost = rule.host.trimmingCharacters(in: .whitespacesAndNewlines).lowercased()
        let expectedUID = rule.uid.trimmingCharacters(in: .whitespacesAndNewlines)
        let expectedName = rule.name.trimmingCharacters(in: .whitespacesAndNewlines)

        if !expectedURL.isEmpty {
            let maskedExpected = maskSubscriptionURL(expectedURL)
            if !curURL.isEmpty && curURL == expectedURL {
                return (true, "url", maskedExpected, "当前订阅地址与配置精确匹配（\(maskedExpected)）")
            }
            if curURL.isEmpty {
                return (false, "url", maskedExpected, "未能读取当前订阅的远程 URL，无法核验指定订阅地址（\(maskedExpected)）")
            }
            return (false, "url", maskedExpected, "当前订阅地址（\(maskSubscriptionURL(curURL))）与配置不匹配（期望 \(maskedExpected)）")
        }

        let hostMatches = !expectedHost.isEmpty && !curHost.isEmpty && (curHost == expectedHost || curHost.contains(expectedHost))
        let uidMatches = !expectedUID.isEmpty && curUID == expectedUID
        let nameMatches = !expectedName.isEmpty && curName == expectedName
        let uidOrNameOK = expectedUID.isEmpty ? nameMatches : uidMatches
        let ok = hostMatches || uidOrNameOK

        if ok {
            if hostMatches {
                let maskedHost = IPMasker.maskPublicIPs(rule.host.trimmingCharacters(in: .whitespacesAndNewlines))
                return (true, "host", maskedHost, "当前订阅地址匹配指定服务器（\(maskedHost)）")
            }
            let label = expectedName.isEmpty ? expectedUID : expectedName
            return (true, "meta", label, "当前订阅与白名单一致")
        }
        if !expectedHost.isEmpty {
            let maskedHost = IPMasker.maskPublicIPs(rule.host.trimmingCharacters(in: .whitespacesAndNewlines))
            return (false, "host", maskedHost, "当前订阅地址未包含指定服务器「\(maskedHost)」，且 UID 不匹配（\(expectedUID)）")
        }
        let label = expectedName.isEmpty ? expectedUID : expectedName
        return (false, "meta", label, "当前订阅不匹配，期望「\(label)」(\(expectedUID))")
    }

    private static func maskedRuleSummary(_ rule: AllowedSubscriptionProfile) -> String {
        let name = rule.name.trimmingCharacters(in: .whitespacesAndNewlines)
        let url = normalizeSubscriptionURL(rule.url)
        if !url.isEmpty {
            let masked = maskSubscriptionURL(url)
            return name.isEmpty ? masked : "\(name)(\(masked))"
        }
        let host = rule.host.trimmingCharacters(in: .whitespacesAndNewlines)
        if !host.isEmpty {
            let masked = IPMasker.maskPublicIPs(host)
            return name.isEmpty ? masked : "\(name)(\(masked))"
        }
        let uid = rule.uid.trimmingCharacters(in: .whitespacesAndNewlines)
        if !name.isEmpty && !uid.isEmpty {
            return "\(name)(\(uid))"
        }
        return name.isEmpty ? uid : name
    }

    static func evaluateSubscription(env: ClashEnvironment, config: GuardConfig) -> (ok: Bool, hasRule: Bool, detail: String) {
        let rules = config.effectiveAllowedProfiles
        guard !rules.isEmpty else {
            return (false, false, "尚未在设置中配置订阅地址、服务器或 UID（禁止默认放行）")
        }

        if rules.count == 1 {
            let single = evaluateSingleSubscriptionRule(env: env, rule: rules[0])
            return (single.ok, true, single.singleDetail)
        }

        for rule in rules {
            let res = evaluateSingleSubscriptionRule(env: env, rule: rule)
            if res.ok {
                switch res.matchKind {
                case "url":
                    return (true, true, "当前订阅地址与白名单精确匹配（\(res.matchedDisplay)，共允许 \(rules.count) 个订阅）")
                case "host":
                    return (true, true, "当前订阅匹配白名单服务器（\(res.matchedDisplay)，共允许 \(rules.count) 个订阅）")
                default:
                    return (true, true, "当前订阅匹配白名单「\(res.matchedDisplay)」（共允许 \(rules.count) 个订阅）")
                }
            }
        }

        let curURL = normalizeSubscriptionURL(env.currentProfileURL ?? "")
        let previewList = rules.prefix(4).map { maskedRuleSummary($0) }.joined(separator: "、")
        let suffix = rules.count > 4 ? " 等 \(rules.count) 个" : ""
        if !curURL.isEmpty {
            return (false, true, "当前订阅地址（\(maskSubscriptionURL(curURL))）与白名单中的 \(rules.count) 个订阅均不匹配（允许：\(previewList)\(suffix)）")
        }
        return (false, true, "当前订阅与白名单中的 \(rules.count) 个订阅均不匹配（允许：\(previewList)\(suffix)）")
    }

    private static func check2_Subscription(env: ClashEnvironment, config: GuardConfig) -> CheckItem {
        let start = Date()
        let subCount = config.effectiveAllowedProfiles.count
        var item = CheckItem(
            id: 2,
            title: subCount > 1 ? "Clash 当前订阅匹配允许订阅（\(subCount) 项）" : "Clash 当前订阅匹配指定订阅"
        )
        let curUID = env.currentProfileUID ?? ""
        let curName = env.currentProfileName ?? ""

        if curUID.isEmpty && curName.isEmpty {
            item.status = .failed
            item.measuredValue = "无法读取"
            let home = FileManager.default.homeDirectoryForCurrentUser.path
            let safeDir = (!home.isEmpty && env.configDir.hasPrefix(home))
                ? "~" + env.configDir.dropFirst(home.count)
                : env.configDir
            item.detail = "未能从 \(safeDir.isEmpty ? "Clash 配置目录" : safeDir) 读取到当前选中的订阅配置"
        } else {
            item.measuredValue = curName.isEmpty ? "UID: \(curUID)" : "\(curName) (\(curUID))"
            let eval = evaluateSubscription(env: env, config: config)
            item.status = eval.ok ? .passed : .failed
            item.detail = eval.detail
        }
        item.elapsedMs = Int(Date().timeIntervalSince(start) * 1000)
        return item
    }

    private static func check3_SystemProxyOrTUN(env: ClashEnvironment, dependencies: CheckDependencies) -> CheckItem {
        let start = Date()
        var item = CheckItem(id: 3, title: "系统代理或 TUN 已开启（二选一即可）")

        guard env.coreRunning else {
            item.status = .failed
            item.measuredValue = "核心未运行"
            item.detail = "Clash 核心未运行，无法建立代理通道"
            item.elapsedMs = Int(Date().timeIntervalSince(start) * 1000)
            return item
        }

        let portOpen = dependencies.isTCPPortOpen("127.0.0.1", env.proxyPort, MonotonicDeadline(timeoutMs: 1000))
        let scutil = dependencies.readScutilProxy()
        let proxyInfo = parseScutilProxy(scutil.stdout)

        let sysProxyOK = proxyInfo.httpEnable && proxyInfo.httpsEnable
            && proxyInfo.httpHost == "127.0.0.1" && proxyInfo.httpsHost == "127.0.0.1"
            && proxyInfo.httpPort == env.proxyPort && proxyInfo.httpsPort == env.proxyPort

        let ifconfig = dependencies.readIfconfig()
        let tunUp = env.tunEnabled || ifconfig.stdout.contains("198.18.0.1")

        if !portOpen {
            item.status = .failed
            item.measuredValue = "端口 :\(env.proxyPort) 不可达"
            item.detail = "本地代理端口 127.0.0.1:\(env.proxyPort) 未监听"
        } else if sysProxyOK && tunUp {
            item.status = .passed
            item.measuredValue = "系统代理 :\(env.proxyPort) + TUN"
            item.detail = "系统 HTTP/HTTPS 代理与 TUN 模式均正常激活"
        } else if sysProxyOK {
            item.status = .passed
            item.measuredValue = "系统代理 127.0.0.1:\(env.proxyPort)"
            item.detail = "系统 HTTP/HTTPS 代理指向 Clash，启动 Claude 时将追加强制代理环境变量"
        } else if tunUp {
            item.status = .passed
            item.measuredValue = "TUN 模式 + 端口 :\(env.proxyPort)"
            item.detail = "TUN 虚拟网卡已接管流量，且代理端口可用"
        } else {
            item.status = .failed
            let actual = proxyInfo.httpEnable ? "\(proxyInfo.httpHost):\(proxyInfo.httpPort)" : "关"
            item.measuredValue = "系统代理:\(actual) / TUN:关"
            item.detail = "系统代理与虚拟网卡（TUN）均未开启，请在 Clash 中至少开启其中一项（推荐开启「系统代理」）"
        }

        item.elapsedMs = Int(Date().timeIntervalSince(start) * 1000)
        return item
    }

    private static func check4_ExitIP(
        env: ClashEnvironment,
        config: GuardConfig,
        overrides: TestOverrides,
        dependencies: CheckDependencies
    ) -> (CheckItem, String?, Int?) {
        let start = Date()
        var item = CheckItem(id: 4, title: "出口 IP 严格等于 \(config.expectedIP.isEmpty ? "（未配置）" : IPMasker.maskPublicIPs(config.expectedIP))")

        guard !config.expectedIP.trimmingCharacters(in: .whitespaces).isEmpty, isValidIPv4(config.expectedIP) else {
            item.status = .failed
            item.measuredValue = "未配置目标 IP"
            item.detail = "请先点击右上角「设置」填写你的期望 Claude 出口 IPv4"
            item.elapsedMs = Int(Date().timeIntervalSince(start) * 1000)
            return (item, nil, nil)
        }

        // Business route gate BEFORE any outbound probe (zero outbound attempts on invalid route/mode)
        if case .blocked(let reason) = OutboundGateEvaluator.evaluateBusinessRoute(env: env, config: config) {
            item.status = .failed
            item.measuredValue = "路由未授权"
            item.detail = "已阻止出口探测（零发包）：\(reason)"
            item.elapsedMs = Int(Date().timeIntervalSince(start) * 1000)
            return (item, nil, nil)
        }

        if let forcedIP = overrides.overrideExitIP {
            item.measuredValue = forcedIP
            if forcedIP == config.expectedIP {
                item.status = .passed
                item.detail = "实测出口 IP 与期望一致（测试覆盖模式）"
            } else {
                item.status = .failed
                item.detail = "实测出口 IP 为 \(forcedIP)，要求严格等于 \(config.expectedIP)"
            }
            item.elapsedMs = Int(Date().timeIntervalSince(start) * 1000)
            return (item, forcedIP, item.elapsedMs)
        }

        // Per-destination route gate for claude.ai, anthropic.com, ipinfo.io, api.anthropic.com
        let claudeGate = OutboundGateEvaluator.evaluateDestinationRoute(host: "claude.ai", env: env, config: config)
        let anthGate = OutboundGateEvaluator.evaluateDestinationRoute(host: "anthropic.com", env: env, config: config)
        let ipinfoGate = OutboundGateEvaluator.evaluateDestinationRoute(host: "ipinfo.io", env: env, config: config)
        let apiGate = OutboundGateEvaluator.evaluateDestinationRoute(host: "api.anthropic.com", env: env, config: config)

        if case .blocked(_, let reason) = claudeGate {
            item.status = .failed
            item.measuredValue = "claude.ai 未授权"
            item.detail = "已阻止 claude.ai 探测（零发包）：\(reason)"
            item.elapsedMs = Int(Date().timeIntervalSince(start) * 1000)
            return (item, nil, nil)
        }
        if case .blocked(_, let reason) = apiGate {
            item.status = .failed
            item.measuredValue = "api.anthropic.com 未授权"
            item.detail = "已阻止 api.anthropic.com 探测（零发包）：\(reason)"
            item.elapsedMs = Int(Date().timeIntervalSince(start) * 1000)
            return (item, nil, nil)
        }

        var traceRes = CommandOutput(exitCode: -1, stdout: "", stderr: "", timedOut: false, elapsedMs: 0)
        var anthRes = CommandOutput(exitCode: -1, stdout: "", stderr: "", timedOut: false, elapsedMs: 0)
        var ipinfoRes = CommandOutput(exitCode: -1, stdout: "", stderr: "", timedOut: false, elapsedMs: 0)
        var apiReachable = false
        let group = DispatchGroup()

        group.enter()
        DispatchQueue.global(qos: .userInitiated).async {
            dependencies.recorder?.record(category: .exitIPTrace, host: "claude.ai")
            traceRes = dependencies.curlViaProxy("https://claude.ai/cdn-cgi/trace", env.proxyPort, 10, false, 3, nil, nil, nil, nil)
            group.leave()
        }

        if case .allowed = anthGate {
            group.enter()
            DispatchQueue.global(qos: .userInitiated).async {
                dependencies.recorder?.record(category: .exitIPTrace, host: "anthropic.com")
                anthRes = dependencies.curlViaProxy("https://anthropic.com/cdn-cgi/trace", env.proxyPort, 10, false, 2, nil, nil, nil, nil)
                group.leave()
            }
        }

        if case .allowed = ipinfoGate {
            group.enter()
            DispatchQueue.global(qos: .userInitiated).async {
                dependencies.recorder?.record(category: .exitIPSecondary, host: "ipinfo.io")
                ipinfoRes = dependencies.curlViaProxy("https://ipinfo.io/ip", env.proxyPort, 10, false, 2, nil, nil, nil, nil)
                group.leave()
            }
        }

        group.enter()
        DispatchQueue.global(qos: .userInitiated).async {
            dependencies.recorder?.record(category: .apiReachability, host: "api.anthropic.com")
            let apiCheck = dependencies.probeHTTPStatusViaProxy("https://api.anthropic.com/v1/messages", env.proxyPort, 8)
            let code = Int(apiCheck.stdout.trimmingCharacters(in: .whitespacesAndNewlines)) ?? 0
            apiReachable = (apiCheck.exitCode == 0 && code >= 200 && code < 500)
            group.leave()
        }

        group.wait()

        guard traceRes.exitCode == 0, let trace = parseCloudflareTrace(traceRes.stdout) else {
            item.status = .failed
            item.measuredValue = "请求失败"
            item.detail = "经代理请求 claude.ai/cdn-cgi/trace 失败（curl 退出码 \(traceRes.exitCode)）"
            item.elapsedMs = Int(Date().timeIntervalSince(start) * 1000)
            return (item, nil, nil)
        }

        let anthTrace = (anthRes.exitCode == 0) ? parseCloudflareTrace(anthRes.stdout) : nil
        let ipinfoIP: String? = (ipinfoRes.exitCode == 0) ? ipinfoRes.stdout.trimmingCharacters(in: .whitespacesAndNewlines) : nil

        let secondarySource: String
        let secondaryIP: String?
        if let anthTrace {
            secondarySource = "anthropic.com"
            secondaryIP = anthTrace.ip
        } else if let ipinfoIP, !ipinfoIP.isEmpty {
            secondarySource = "ipinfo.io"
            secondaryIP = ipinfoIP
        } else {
            secondarySource = "交叉源"
            secondaryIP = nil
        }

        if trace.ip != config.expectedIP {
            item.status = .failed
            item.measuredValue = "\(trace.ip) (\(trace.country))"
            item.detail = "claude.ai 实测出口 IP 为 \(trace.ip)，不符合要求的 \(config.expectedIP)"
        } else if !config.expectedCountry.isEmpty && trace.country.uppercased() != config.expectedCountry.uppercased() {
            item.status = .failed
            item.measuredValue = "\(trace.ip) (\(trace.country))"
            item.detail = "出口地区为 \(trace.country)，不符合要求的 \(config.expectedCountry)"
        } else if let secondaryIP, secondaryIP != config.expectedIP {
            item.status = .failed
            item.measuredValue = "claude:\(trace.ip) / \(secondarySource):\(secondaryIP)"
            item.detail = "多源出口 IP 不一致：\(secondarySource) 返回 \(secondaryIP)，要求 \(config.expectedIP)"
        } else if secondaryIP == nil {
            item.status = .failed
            item.measuredValue = "claude:\(trace.ip) / 交叉校验失败"
            item.detail = "anthropic.com 与 ipinfo.io 交叉校验均失败或路由未授权，按 fail-closed 拦截"
        } else if !apiReachable {
            item.status = .failed
            item.measuredValue = "api.anthropic.com 不可达"
            item.detail = "经代理连通 api.anthropic.com 失败，请检查代理线路"
        } else {
            item.status = .passed
            item.measuredValue = "\(trace.ip) · \(trace.country) (\(trace.colo))"
            item.detail = "claude.ai、\(secondarySource) 均匹配目标 IP，api.anthropic.com 经代理可达"
        }

        item.elapsedMs = Int(Date().timeIntervalSince(start) * 1000)
        return (item, trace.ip, traceRes.elapsedMs)
    }

    static var scoreCacheURL: URL {
        GuardPaths.current.scoreCacheURL
    }
    private static let scoreCacheTTL: TimeInterval = 24 * 3600

    struct CachedScore: Codable {
        let expectedIP: String
        let trustScore: Double
        let cidr: String
        let countryCode: String
        let verifiedAt: TimeInterval
    }

    static func saveScoreCache(ip: String, score: Double, cidr: String, country: String) {
        let payload = CachedScore(
            expectedIP: ip,
            trustScore: score,
            cidr: cidr,
            countryCode: country,
            verifiedAt: Date().timeIntervalSince1970
        )
        if let data = try? JSONEncoder().encode(payload) {
            try? SecureFileWriter.writeAtomic0600(data, to: scoreCacheURL)
        }
    }

    private static func loadValidScoreCache(ip: String, minScore: Double, expectedCountry: String) -> CachedScore? {
        guard let data = try? Data(contentsOf: scoreCacheURL),
              let cached = try? JSONDecoder().decode(CachedScore.self, from: data) else { return nil }
        let age = Date().timeIntervalSince1970 - cached.verifiedAt
        guard cached.expectedIP == ip,
              age >= 0 && age <= scoreCacheTTL,
              ipv4(ip, isInCIDR: cached.cidr),
              cached.trustScore >= minScore,
              !restrictedCountries.contains(cached.countryCode.uppercased()),
              (expectedCountry.isEmpty || cached.countryCode.uppercased() == expectedCountry.uppercased()) else {
            return nil
        }
        return cached
    }

    private static func check5_NetCoffeeScore(
        env: ClashEnvironment,
        config: GuardConfig,
        observedIP: String?,
        exitIPPassed: Bool,
        overrides: TestOverrides,
        dependencies: CheckDependencies
    ) -> CheckItem {
        let start = Date()
        var item = CheckItem(id: 5, title: "ip.net.coffee 声誉参考分 ≥ \(Int(config.minScore))")
        item.manualURL = URL(string: "https://ip.net.coffee/claude/")

        // Route gates STRICTLY BEFORE loadValidScoreCache (prevents stale cache from bypassing blocked route!)
        if case .blocked(let reason) = OutboundGateEvaluator.evaluateBusinessRoute(env: env, config: config) {
            item.status = .failed
            item.measuredValue = "路由未授权"
            item.detail = "已阻止 ip.net.coffee 查询（零发包、禁用缓存回退）：\(reason)"
            item.allowsManualConfirm = false
            item.elapsedMs = Int(Date().timeIntervalSince(start) * 1000)
            return item
        }
        if case .blocked(_, let reason) = OutboundGateEvaluator.evaluateDestinationRoute(host: "ip.net.coffee", env: env, config: config) {
            item.status = .failed
            item.measuredValue = "路由未授权"
            item.detail = "ip.net.coffee 路由未通过门控（零发包、禁止人工覆盖）：\(reason)"
            item.allowsManualConfirm = false
            item.elapsedMs = Int(Date().timeIntervalSince(start) * 1000)
            return item
        }

        if overrides.forceScoreUnavailable {
            item.status = .failed
            item.measuredValue = "接口暂不可达"
            item.detail = "无法自动获取 ip.net.coffee 分数（不默认放行；可点击手动查看并在确认无误后单次放行）"
            item.allowsManualConfirm = exitIPPassed
            item.elapsedMs = Int(Date().timeIntervalSince(start) * 1000)
            return item
        }

        if let forcedScore = overrides.overrideScore {
            item.measuredValue = "\(Int(forcedScore)) 分"
            if forcedScore >= config.minScore {
                item.status = .passed
                item.detail = "第三方参考分达标（测试覆盖模式）"
            } else {
                item.status = .failed
                item.detail = "实测参考分 \(Int(forcedScore)) 低于最低要求 \(Int(config.minScore))（评分不达标禁止放行）"
            }
            item.elapsedMs = Int(Date().timeIntervalSince(start) * 1000)
            return item
        }

        let targetIP = observedIP ?? config.expectedIP
        guard isValidIPv4(targetIP) else {
            item.status = .failed
            item.measuredValue = "无有效出口 IP"
            item.detail = "未获取到合法出口 IP，无法查询参考分"
            item.elapsedMs = Int(Date().timeIntervalSince(start) * 1000)
            return item
        }

        let apiURL = "https://ip.net.coffee/api/iprisk/\(targetIP)"
        dependencies.recorder?.record(category: .netCoffeeScore, host: "ip.net.coffee")
        let res = dependencies.curlViaProxy(apiURL, env.proxyPort, 10, false, 3, nil, nil, nil, nil)
        guard res.exitCode == 0,
              let data = res.stdout.data(using: .utf8),
              let json = try? JSONSerialization.jsonObject(with: data) as? [String: Any] else {
            if exitIPPassed, let cached = loadValidScoreCache(ip: targetIP, minScore: config.minScore, expectedCountry: config.expectedCountry) {
                item.status = .passed
                item.measuredValue = "\(Int(cached.trustScore)) 分 · 24h缓存"
                item.detail = "ip.net.coffee 接口暂不可达（curl \(res.exitCode)），已使用 24 小时内同 IP 缓存结果（\(cached.cidr)）"
            } else {
                item.status = .failed
                item.measuredValue = "接口暂不可达"
                item.detail = "请求 ip.net.coffee 失败（curl \(res.exitCode)）且无有效缓存；可手动查看后确认单次放行"
                item.allowsManualConfirm = exitIPPassed
            }
            item.elapsedMs = Int(Date().timeIntervalSince(start) * 1000)
            return item
        }

        guard let score = (json["trust_score"] as? NSNumber)?.doubleValue,
              score.isFinite, score >= 0, score <= 100,
              let cidr = json["cidr"] as? String,
              let country = (json["countryCode"] as? String)?.uppercased() else {
            item.status = .failed
            item.measuredValue = "解析异常"
            item.detail = "ip.net.coffee 返回字段变化或解析失败；可手动查看后确认单次放行"
            item.allowsManualConfirm = exitIPPassed
            item.elapsedMs = Int(Date().timeIntervalSince(start) * 1000)
            return item
        }

        guard ipv4(targetIP, isInCIDR: cidr) else {
            item.status = .failed
            item.measuredValue = "CIDR 不匹配 (\(cidr))"
            item.detail = "返回的评分段 \(cidr) 未包含实际出口 IP \(targetIP)"
            item.elapsedMs = Int(Date().timeIntervalSince(start) * 1000)
            return item
        }

        if restrictedCountries.contains(country) || (!config.expectedCountry.isEmpty && country != config.expectedCountry.uppercased()) {
            item.status = .failed
            item.measuredValue = "\(Int(score)) 分 · \(country)"
            item.detail = "评分地区为 \(country)，不符合要求（\(config.expectedCountry)）或属于受限地区（不可放行）"
        } else if score < config.minScore {
            item.status = .failed
            item.measuredValue = "\(Int(score)) 分 (\(cidr))"
            item.detail = "参考分 \(Int(score)) 低于最低要求 \(Int(config.minScore))（评分过低，禁止放行）"
        } else {
            saveScoreCache(ip: targetIP, score: score, cidr: cidr, country: country)
            item.status = .passed
            item.measuredValue = "\(Int(score)) 分 · \(country) (\(cidr))"
            item.detail = "第三方声誉参考分达标（仅供参考，不代表官方风控结果）"
        }

        item.elapsedMs = Int(Date().timeIntervalSince(start) * 1000)
        return item
    }

    private static func check6_DNSLeak(
        env: ClashEnvironment,
        config: GuardConfig,
        overrides: TestOverrides,
        dependencies: CheckDependencies
    ) -> CheckItem {
        let start = Date()
        var item = CheckItem(id: 6, title: "Clash DNS 出口抽检未见受限地区")

        // Business route gate BEFORE any dig or geo lookup
        if case .blocked(let reason) = OutboundGateEvaluator.evaluateBusinessRoute(env: env, config: config) {
            item.status = .failed
            item.measuredValue = "路由未授权"
            item.detail = "已阻止 DNS 抽检（零发包）：\(reason)"
            item.elapsedMs = Int(Date().timeIntervalSince(start) * 1000)
            return item
        }

        if let forcedLeak = overrides.forceDNSLeakIP {
            item.status = .failed
            item.measuredValue = "泄漏: \(forcedLeak)"
            item.detail = "检测到 DNS 出口归属受限地区（\(forcedLeak)）"
            item.elapsedMs = Int(Date().timeIntervalSince(start) * 1000)
            return item
        }

        guard env.dnsEnabled else {
            item.status = .failed
            item.measuredValue = "Clash DNS 未启用"
            item.detail = "Clash 配置中 dns.enable 未开启，无法确认代理侧 DNS 出口"
            item.elapsedMs = Int(Date().timeIntervalSince(start) * 1000)
            return item
        }

        let dnsHost = env.dnsListenHost
        let dnsPort = env.dnsListenPort
        dependencies.recorder?.record(category: .dnsQuery, host: "\(dnsHost):\(dnsPort)")
        let akamai = dependencies.digQuery(dnsHost, dnsPort, .udp, "TXT", "whoami.ds.akahelp.net", 4)
        dependencies.recorder?.record(category: .dnsQuery, host: "\(dnsHost):\(dnsPort)")
        let google = dependencies.digQuery(dnsHost, dnsPort, .udp, "TXT", "o-o.myaddr.l.google.com", 4)

        var resolverIPs: [String] = []
        var ecsIP: String? = nil

        for line in akamai.stdout.split(separator: "\n") {
            let cleaned = line.replacingOccurrences(of: "\"", with: "")
            let parts = cleaned.split(whereSeparator: { $0.isWhitespace }).map(String.init)
            if parts.count >= 2 {
                if parts[0] == "ns" || parts[0] == "ip" {
                    resolverIPs.append(parts[1])
                } else if parts[0] == "ecs" {
                    let ipOnly = parts[1].split(separator: "/").first.map(String.init) ?? parts[1]
                    ecsIP = ipOnly
                }
            }
        }
        for line in google.stdout.split(separator: "\n") {
            let cleaned = line.replacingOccurrences(of: "\"", with: "").trimmingCharacters(in: .whitespacesAndNewlines)
            if !cleaned.isEmpty && !cleaned.hasPrefix(";") && !cleaned.contains(" ") {
                resolverIPs.append(cleaned)
            }
        }

        guard !resolverIPs.isEmpty || ecsIP != nil else {
            item.status = .failed
            item.measuredValue = "未验证"
            item.detail = "Clash DNS (\(dnsHost):\(dnsPort)) 探测无响应，无法确认 DNS 出口（fail-closed）"
            item.elapsedMs = Int(Date().timeIntervalSince(start) * 1000)
            return item
        }

        var checkTargets: [(label: String, ip: String)] = []
        if let ecsIP { checkTargets.append(("ECS", ecsIP)) }
        for ip in Array(Set(resolverIPs)).sorted().prefix(2) {
            checkTargets.append(("DNS", ip))
        }

        var summaryTags: [String] = []
        for target in checkTargets {
            if let known = knownOverseasResolverLabel(target.ip) {
                summaryTags.append("\(target.label):\(known)")
                continue
            }
            let geo = lookupCountryViaProxy(ip: target.ip, env: env, config: config, dependencies: dependencies)
            if let country = geo.country {
                if restrictedCountries.contains(country) {
                    item.status = .failed
                    item.measuredValue = "\(target.label) \(target.ip) (\(country))"
                    item.detail = "检测到 DNS 出口归属受限地区 \(country)：\(target.ip)（\(geo.isp ?? country)）"
                    item.elapsedMs = Int(Date().timeIntervalSince(start) * 1000)
                    return item
                }
                summaryTags.append("\(target.label):\(target.ip)(\(country))")
            } else {
                item.status = .failed
                item.measuredValue = "\(target.ip) (归属未知)"
                item.detail = "无法确认 DNS 解析器 \(target.ip) 的国家归属，按 fail-closed 拦截"
                item.elapsedMs = Int(Date().timeIntervalSince(start) * 1000)
                return item
            }
        }

        item.status = .passed
        item.measuredValue = summaryTags.joined(separator: " · ")
        item.detail = "抽检 Clash DNS (\(dnsHost):\(dnsPort)) 未见受限地区归属（注：HTTPS 代理下由远端解析，不代表全系统无直连 DNS）"
        item.elapsedMs = Int(Date().timeIntervalSince(start) * 1000)
        return item
    }

    private static func check7_IPv6Leak(
        env: ClashEnvironment,
        config: GuardConfig,
        overrides: TestOverrides,
        dependencies: CheckDependencies
    ) -> CheckItem {
        let start = Date()
        var item = CheckItem(id: 7, title: "本机无公网 IPv6 地址且核心 IPv6 关闭")

        if overrides.forceIPv6Unverified {
            item.status = .failed
            item.measuredValue = "未验证"
            item.detail = "无法确认 IPv6 状态（按要求未验证即不通过）"
            item.elapsedMs = Int(Date().timeIntervalSince(start) * 1000)
            return item
        }

        let ifconfig = dependencies.readIfconfig()
        guard ifconfig.exitCode == 0 else {
            item.status = .failed
            item.measuredValue = "未验证"
            item.detail = "读取网卡信息失败，无法验证 IPv6 状态（未验证按不通过处理）"
            item.elapsedMs = Int(Date().timeIntervalSince(start) * 1000)
            return item
        }

        let globalIPv6s = extractGlobalIPv6Addresses(from: ifconfig.stdout)
        if !globalIPv6s.isEmpty {
            item.status = .failed
            item.measuredValue = "存在公网 IPv6 (\(globalIPv6s[0]))"
            item.detail = "本机网卡分配了公网 IPv6 地址（\(globalIPv6s[0])），存在直连暴露真实位置风险"
            item.elapsedMs = Int(Date().timeIntervalSince(start) * 1000)
            return item
        }

        // Strict fail-closed on coreIPv6 == nil (NEVER treat nil as false!)
        guard let coreIPv6 = env.coreIPv6 else {
            item.status = .failed
            item.measuredValue = "核心 IPv6 未知"
            item.detail = "无法读取 Clash 核心 IPv6 配置（coreIPv6 == nil），禁止将未知视为关闭（fail-closed）"
            item.elapsedMs = Int(Date().timeIntervalSince(start) * 1000)
            return item
        }

        if coreIPv6 {
            item.status = .failed
            item.measuredValue = "Clash 核心 IPv6 开启"
            item.detail = "建议关闭 Clash 核心 IPv6（当前 ipv6: true），避免代理侧 IPv6 泄漏"
            item.elapsedMs = Int(Date().timeIntervalSince(start) * 1000)
            return item
        }

        // Default: skip direct public IPv6 literal probe unless explicitly enabled AND running in `.live`
        if !config.enableDirectIPv6Probe || GuardRuntime.shared.policy != .live {
            item.status = .passed
            item.measuredValue = "无公网 IPv6 · 核心 IPv6 关"
            item.detail = "本机网卡未见公网 IPv6 且核心 IPv6 已关闭（默认跳过公网直连 IPv6 探针，零公网直连发包）"
            item.elapsedMs = Int(Date().timeIntervalSince(start) * 1000)
            return item
        }

        dependencies.recorder?.record(category: .directIPv6, host: "2606:4700:4700::1111")
        let directProbe = dependencies.probeDirectIPv6Literal(4)
        var leakedIPv6: String? = nil
        if directProbe.exitCode == 0 {
            for line in directProbe.stdout.split(separator: "\n") {
                if line.hasPrefix("ip=") {
                    let ipVal = String(line.dropFirst(3)).trimmingCharacters(in: .whitespacesAndNewlines)
                    if ipVal.contains(":") { leakedIPv6 = ipVal }
                }
            }
        }

        if let leakedIPv6 {
            item.status = .failed
            item.measuredValue = "泄漏: \(leakedIPv6)"
            item.detail = "检测到本机存在可直连公网的 IPv6 出口（\(leakedIPv6)），可能暴露真实位置"
        } else if directProbe.exitCode != 0 {
            item.status = .passed
            item.measuredValue = "无公网 IPv6 · 核心关 · 探针不可达"
            item.detail = "本机网卡未见公网 IPv6、核心 IPv6 已关闭且主动直连探针不可达"
        } else {
            item.status = .failed
            item.measuredValue = "未验证"
            item.detail = "IPv6 探测返回非预期响应，按不通过处理"
        }

        item.elapsedMs = Int(Date().timeIntervalSince(start) * 1000)
        return item
    }

    private static func check8_SelectedNode(
        env: ClashEnvironment,
        config: GuardConfig,
        observedIP: String?,
        traceLatencyMs: Int?
    ) -> CheckItem {
        let start = Date()
        var item = CheckItem(id: 8, title: config.requireGlobalMode ? "Clash 全局模式与固定节点连通正常" : "Clash 实际路由节点连通正常")

        switch OutboundGateEvaluator.evaluateBusinessRoute(env: env, config: config) {
        case .blocked(let reason):
            item.status = .failed
            if let mode = env.mode {
                item.measuredValue = "模式:\(mode)\(env.selectedNode.map { " · \($0)" } ?? "")"
            } else {
                item.measuredValue = "路由未验证"
            }
            item.detail = reason
            item.elapsedMs = Int(Date().timeIntervalSince(start) * 1000)
            return item

        case .allowed(let node):
            guard observedIP == config.expectedIP else {
                item.status = .failed
                item.measuredValue = "\(node) → \(observedIP ?? "不可达")"
                item.detail = "当前节点实测出口不是 \(config.expectedIP)"
                item.elapsedMs = Int(Date().timeIntervalSince(start) * 1000)
                return item
            }

            let dialerTag = (env.selectedNodeDialerProxy?.isEmpty == false) ? " (链式:\(env.selectedNodeDialerProxy!))" : ""
            let routePrefix = (env.mode == "rule") ? "[\(env.effectiveRouteGroup)] " : ""
            let latency = traceLatencyMs ?? Int(Date().timeIntervalSince(start) * 1000)
            if latency > config.maxLatencyMs {
                item.status = .failed
                item.measuredValue = "\(node)\(dialerTag) · \(latency)ms"
                item.detail = "代理连通延迟过高（\(latency)ms > 阈值 \(config.maxLatencyMs)ms）"
            } else {
                item.status = .passed
                item.measuredValue = "\(routePrefix)\(node)\(dialerTag) · \(latency)ms"
                item.detail = "固定落地节点匹配当前订阅（\(env.mode ?? "global") 模式），出口连通正常"
            }
        }

        item.elapsedMs = Int(Date().timeIntervalSince(start) * 1000)
        return item
    }

    // MARK: - LuLu Plist & Rules Pure-Swift Inspector

    static let defaultLuLuPrefsPath = "/Library/Objective-See/LuLu/preferences.plist"
    static let defaultLuLuRulesPath = "/Library/Objective-See/LuLu/rules.plist"

    private static func keyedArchiverUIDIndex(_ value: Any) -> Int? {
        guard !(value is [String: Any]),
              !(value is [Any]),
              !(value is String),
              !(value is NSNumber),
              !(value is Data),
              !(value is Date) else {
            return nil
        }
        let desc = String(describing: value)
        guard desc.hasPrefix("<CFKeyedArchiverUID "),
              let range = desc.range(of: "value = "),
              let end = desc[range.upperBound...].firstIndex(of: "}") else {
            return nil
        }
        return Int(desc[range.upperBound..<end].trimmingCharacters(in: .whitespaces))
    }

    private static func resolveKeyedArchiveObject(_ value: Any, objects: [Any], depth: Int = 0) -> Any {
        guard depth < 24 else { return "" }
        if let idx = keyedArchiverUIDIndex(value), idx >= 0, idx < objects.count {
            return resolveKeyedArchiveObject(objects[idx], objects: objects, depth: depth + 1)
        }
        if let dict = value as? [String: Any] {
            if let keys = dict["NS.keys"] as? [Any], let vals = dict["NS.objects"] as? [Any] {
                var out: [String: Any] = [:]
                out.reserveCapacity(keys.count)
                for (k, v) in zip(keys, vals) {
                    if let ks = resolveKeyedArchiveObject(k, objects: objects, depth: depth + 1) as? String {
                        out[ks] = resolveKeyedArchiveObject(v, objects: objects, depth: depth + 1)
                    }
                }
                return out
            }
            if let arr = dict["NS.objects"] as? [Any] {
                return arr.map { resolveKeyedArchiveObject($0, objects: objects, depth: depth + 1) }
            }
            var out: [String: Any] = [:]
            for (k, v) in dict where k != "$class" {
                out[k] = resolveKeyedArchiveObject(v, objects: objects, depth: depth + 1)
            }
            return out
        }
        if let arr = value as? [Any] {
            return arr.map { resolveKeyedArchiveObject($0, objects: objects, depth: depth + 1) }
        }
        return value
    }

    static func readLiveLuLuAuditSnapshot(
        includeRules: Bool = true,
        prefsPath: String = defaultLuLuPrefsPath,
        rulesPath: String = defaultLuLuRulesPath
    ) -> LuLuAuditSnapshot {
        var snapshot = LuLuAuditSnapshot()

        // 1) Read preferences.plist (~1KB, fast enough for 250ms watchdog)
        do {
            let prefsData = try Data(contentsOf: URL(fileURLWithPath: prefsPath))
            if let dict = try PropertyListSerialization.propertyList(from: prefsData, options: [], format: nil) as? [String: Any] {
                snapshot.prefsReadable = true
                snapshot.disabled = (dict["disabled"] as? NSNumber)?.boolValue ?? (dict["disabled"] as? Bool)
                snapshot.passiveMode = (dict["passiveMode"] as? NSNumber)?.boolValue ?? (dict["passiveMode"] as? Bool)
                snapshot.allowLocalHost = (dict["allowLocalHost"] as? NSNumber)?.boolValue ?? (dict["allowLocalHost"] as? Bool)
            } else {
                snapshot.parseError = "LuLu preferences.plist 结构异常"
            }
        } catch {
            snapshot.parseError = "读取 LuLu preferences.plist 失败：\(error.localizedDescription)"
        }

        guard includeRules else { return snapshot }

        // 2) Read rules.plist (NSKeyedArchiver binary plist)
        do {
            let rulesData = try Data(contentsOf: URL(fileURLWithPath: rulesPath))
            guard let raw = try PropertyListSerialization.propertyList(from: rulesData, options: [], format: nil) as? [String: Any],
                  let objects = raw["$objects"] as? [Any],
                  let top = raw["$top"] as? [String: Any],
                  let rootRef = top["root"],
                  let rootDict = resolveKeyedArchiveObject(rootRef, objects: objects) as? [String: Any] else {
                snapshot.parseError = "LuLu rules.plist 结构异常，无法解析规则表"
                return snapshot
            }

            var parsedRules: [LuLuRuleSummary] = []
            for (groupKey, rawGroup) in rootDict {
                guard let groupDict = rawGroup as? [String: Any],
                      let rawRules = groupDict["rules"] as? [[String: Any]] else {
                    continue
                }
                for r in rawRules {
                    let action = (r["action"] as? NSNumber)?.intValue ?? -1
                    let rawAddr = (r["endpointAddr"] as? String) ?? ""
                    let rawPort = (r["endpointPort"] as? String) ?? ""
                    let addr = (rawAddr == "$null") ? "" : rawAddr.trimmingCharacters(in: .whitespacesAndNewlines)
                    let port = (rawPort == "$null") ? "" : rawPort.trimmingCharacters(in: .whitespacesAndNewlines)
                    let rawPath = (r["path"] as? String) ?? ""
                    let path = (rawPath == "$null") ? "" : rawPath
                    let isDisabled = (r["isDisabled"] as? NSNumber)?.boolValue ?? (r["isDisabled"] as? Bool) ?? false
                    parsedRules.append(LuLuRuleSummary(
                        groupKey: groupKey,
                        action: action,
                        endpointAddr: addr,
                        endpointPort: port,
                        isDisabled: isDisabled,
                        path: path
                    ))
                }
            }
            snapshot.rulesReadable = true
            snapshot.rules = parsedRules
        } catch {
            snapshot.parseError = "读取 LuLu rules.plist 失败：\(error.localizedDescription)"
        }

        return snapshot
    }

    static func evaluateLuLuPreferences(
        _ snapshot: LuLuAuditSnapshot,
        config: GuardConfig
    ) -> (ok: Bool, shortStatus: String, reason: String) {
        guard snapshot.prefsReadable else {
            return (false, "偏好不可读", snapshot.parseError ?? "无法读取 /Library/Objective-See/LuLu/preferences.plist（fail-closed）")
        }
        if snapshot.disabled != false {
            return (false, "防火墙已禁用", "LuLu 防火墙总开关处于禁用状态（disabled=\(snapshot.disabled.map(String.init) ?? "nil")），请在菜单栏 LuLu 图标中点击 Enable")
        }
        if snapshot.passiveMode == true {
            return (false, "被动模式告警", "LuLu 当前处于 Passive Mode（被动模式），不会拦截非法出站，请在 LuLu Settings 关闭 Passive Mode")
        }
        if config.requireLuLuStrictLocalhost && snapshot.allowLocalHost != false {
            return (
                false,
                "Allow Localhost 未关",
                "LuLu 仍开启 Allow Localhost（allowLocalHost=true），Claude 可直接绕过 17897 门禁偷走 127.0.0.1:7897！请先在 LuLu Rules 给 Claude护盾.app 放行 127.0.0.1:*，再到 LuLu Settings 取消勾选 Allow Localhost"
            )
        }
        return (true, snapshot.allowLocalHost == false ? "严格回环已开启" : "偏好正常", "")
    }

    static func evaluateLuLuSnapshot(
        _ snapshot: LuLuAuditSnapshot,
        config: GuardConfig,
        requireDesktopRules: Bool = true,
        requireCLIRules: Bool = true
    ) -> (ok: Bool, shortStatus: String, detail: String) {
        let prefEval = evaluateLuLuPreferences(snapshot, config: config)
        guard prefEval.ok else {
            return (false, prefEval.shortStatus, prefEval.reason)
        }

        guard snapshot.rulesReadable else {
            return (false, "规则表不可读", snapshot.parseError ?? "无法读取 /Library/Objective-See/LuLu/rules.plist（fail-closed）")
        }

        let activeRules = snapshot.rules.filter { !$0.isDisabled }

        func isClaudeRelated(_ r: LuLuRuleSummary) -> Bool {
            let gk = r.groupKey.lowercased()
            let p = r.path.lowercased()
            if gk.contains("claude-guard") || gk.contains("护盾") || gk.contains("安全启动") || p.contains("claude护盾") || p.contains("claude 护盾") || p.contains("claude 安全启动") || p.contains("claude-guard") {
                return false
            }
            return gk.contains("com.anthropic.claude")
                || gk.contains("shipit:")
                || gk.contains("/applications/claude.app")
                || gk.contains("/.local/share/claude/versions")
                || gk.contains("/application support/claude/claude-code")
                || p.hasPrefix("/applications/claude.app")
                || p.contains("/.local/share/claude/versions")
                || p.contains("/application support/claude/claude-code")
                || p.contains("squirrel.framework/versions/a/resources/shipit")
        }

        func isExactGateAllow(_ r: LuLuRuleSummary) -> Bool {
            r.action == 1 && r.endpointAddr == "127.0.0.1" && r.endpointPort == "\(LocalGateProxy.defaultPort)"
        }

        func isWildcardBlock(_ r: LuLuRuleSummary) -> Bool {
            let anyAddr = r.endpointAddr == "*" || r.endpointAddr.isEmpty
            let anyPort = r.endpointPort == "*" || r.endpointPort.isEmpty
            return r.action == 0 && anyAddr && anyPort
        }

        let claudeRules = activeRules.filter(isClaudeRelated)

        // 1) Forbid ANY active Allow rule on Claude/Anthropic/ShipIt that is not strictly 127.0.0.1:17897
        if let strayAllow = claudeRules.first(where: { $0.action == 1 && !isExactGateAllow($0) }) {
            let ep = "\(strayAllow.endpointAddr.isEmpty ? "*" : strayAllow.endpointAddr):\(strayAllow.endpointPort.isEmpty ? "*" : strayAllow.endpointPort)"
            return (
                false,
                "残留宽泛放行规则",
                "检测到 Claude 相关程序存在非 17897 放行规则：\(strayAllow.groupKey) -> Allow \(ep)，请在 LuLu Rules 中删除！"
            )
        }

        // 2) ShipIt must NEVER have any Allow rule, and must have Block *:* when desktop is installed
        let shipItRules = claudeRules.filter {
            $0.groupKey.lowercased().hasPrefix("shipit:") || $0.path.lowercased().hasSuffix("/shipit")
        }
        if shipItRules.contains(where: { $0.action == 1 }) {
            return (false, "ShipIt 被错误放行", "检测到 ShipIt 存在 Allow 规则，请删除并仅保留 Block *:*")
        }

        func hasGatePair(matching pred: (LuLuRuleSummary) -> Bool) -> Bool {
            let group = claudeRules.filter(pred)
            return group.contains(where: isExactGateAllow) && group.contains(where: isWildcardBlock)
        }

        var missing: [String] = []

        if requireDesktopRules {
            let desktopMainOK = hasGatePair {
                let gk = $0.groupKey.lowercased()
                let p = $0.path.lowercased()
                let isHelper = gk.contains("helper") || p.contains("claude helper")
                let isShipIt = gk.hasPrefix("shipit:") || p.hasSuffix("/shipit")
                return !isHelper && !isShipIt && (gk.hasPrefix("com.anthropic.claudefordesktop:") || gk == "/applications/claude.app" || p == "/applications/claude.app" || p == "/applications/claude.app/contents/macos/claude")
            }
            if !desktopMainOK { missing.append("桌面端主进程(Claude.app)") }

            let helperOK = hasGatePair {
                let gk = $0.groupKey.lowercased()
                let p = $0.path.lowercased()
                return gk.hasPrefix("com.anthropic.claudefordesktop.helper:") || p.contains("claude helper")
            }
            if !helperOK { missing.append("桌面端 Helper") }

            let shipItOK = shipItRules.contains(where: isWildcardBlock)
            if !shipItOK { missing.append("ShipIt(Block *:*)") }
        }

        if requireCLIRules {
            let cliSigOK = hasGatePair {
                $0.groupKey.lowercased().hasPrefix("com.anthropic.claude-code:")
            }
            if !cliSigOK { missing.append("Claude Code 签名组(com.anthropic.claude-code)") }

            let cliDirOK = hasGatePair {
                $0.groupKey.lowercased().hasSuffix("/.local/share/claude/versions")
                    || $0.path.lowercased().hasSuffix("/.local/share/claude/versions")
            }
            if !cliDirOK { missing.append("CLI 目录(~/.local/share/claude/versions)") }
        }

        if !missing.isEmpty {
            return (
                false,
                "缺少 \(missing.count) 组规则",
                "LuLu 缺少必要的 Claude 17897 门禁规则（Allow 127.0.0.1:17897 + Block *:*）：\(missing.joined(separator: "、"))。可运行 ./scripts/print-lulu-paths.sh 照抄配置"
            )
        }

        let strictLabel = (snapshot.allowLocalHost == false) ? "严格回环拦截" : "回环未收紧"
        return (
            true,
            "在线 · \(strictLabel) · \(claudeRules.count) 条规则已验",
            "已实读 LuLu preferences.plist 与 rules.plist：防火墙已启用（disabled=false、passiveMode=false、allowLocalHost=\(snapshot.allowLocalHost == true ? "true" : "false")），Claude 全链路仅放行 127.0.0.1:\(LocalGateProxy.defaultPort) 且无宽泛 Allow 残留"
        )
    }

    private static func check9_LuLuFirewall(
        env: ClashEnvironment,
        config: GuardConfig,
        overrides: TestOverrides,
        dependencies: CheckDependencies
    ) -> CheckItem {
        let start = Date()
        let title = config.requireLuLuStrictLocalhost ? "LuLu 防火墙激活与 17897 严格规则" : "LuLu 防火墙激活与出站规则"
        var item = CheckItem(id: 9, title: title)
        item.actionLabel = "打开 LuLu"
        item.actionAppPath = "/Applications/LuLu.app"

        if overrides.forceLuLuStopped {
            item.status = .failed
            item.measuredValue = "未运行"
            item.detail = "未检测到 LuLu 网络扩展与主程序运行，请先启动 LuLu"
            item.elapsedMs = Int(Date().timeIntervalSince(start) * 1000)
            return item
        }

        guard env.luluInstalled else {
            item.status = .failed
            item.measuredValue = "未安装"
            item.detail = "未检测到 /Applications/LuLu.app（如不使用 LuLu 可在右上角设置中关闭此项要求）"
            item.actionLabel = nil
            item.actionAppPath = nil
            item.elapsedMs = Int(Date().timeIntervalSince(start) * 1000)
            return item
        }

        let extList = dependencies.readSystemExtensionsList()
        let extActivated = extList.stdout.split(separator: "\n").contains {
            let l = $0.lowercased()
            return l.contains("com.objective-see.lulu.extension") && l.contains("activated enabled")
        }

        if env.luluExtensionRunning && extActivated && env.luluAppRunning {
            let snapshot = dependencies.readLuLuAuditSnapshot(true)
            let hasDesktop = ClaudeAppLock.exists()
            let hasCLI = !ClaudeAppLock.cliBinaryPaths().isEmpty
            let requireDesktop = hasDesktop || !hasCLI
            let requireCLI = hasCLI || !hasDesktop
            let eval = evaluateLuLuSnapshot(
                snapshot,
                config: config,
                requireDesktopRules: requireDesktop,
                requireCLIRules: requireCLI
            )
            if eval.ok {
                item.status = .passed
                item.measuredValue = eval.shortStatus
                item.detail = eval.detail
                item.actionLabel = nil
                item.actionAppPath = nil
            } else {
                item.status = .failed
                item.measuredValue = eval.shortStatus
                item.detail = eval.detail
            }
        } else if env.luluExtensionRunning && extActivated && !env.luluAppRunning {
            item.status = .failed
            item.measuredValue = "主程序已关闭 · 扩展仍在"
            item.detail = "LuLu 主程序已退出（底层扩展虽仍在运行，但无法核验或弹窗控制，请先打开 LuLu）"
        } else {
            item.status = .failed
            item.measuredValue = env.luluAppRunning ? "网络扩展未激活" : "未运行"
            item.detail = "未检测到 LuLu 网络扩展处于激活运行状态，请打开 LuLu 并检查系统网络扩展开关"
        }

        item.elapsedMs = Int(Date().timeIntervalSince(start) * 1000)
        return item
    }

    // MARK: - User-Initiated Onboarding Exit IP Probe (Fail-Closed & Route-Gated)

    struct SetupExitProbeResult: Equatable {
        let ip: String
        let country: String
        let colo: String
        let node: String?
    }

    enum SetupProbeError: Error, LocalizedError, Equatable {
        case policyBlocked(String)
        case routeBlocked(String)
        case proxyUnavailable(String)
        case probeFailed(String)
        case restrictedRegion(ip: String, country: String)

        var errorDescription: String? {
            switch self {
            case .policyBlocked(let msg): return msg
            case .routeBlocked(let reason): return "已阻止读取（零发包）：\(reason)"
            case .proxyUnavailable(let msg): return msg
            case .probeFailed(let msg): return msg
            case .restrictedRegion(let ip, let country):
                return "当前代理出口位于受限地区 \(country)（\(IPMasker.maskPublicIPs(ip))），请先切换至非受限落地节点后再读取"
            }
        }
    }

    /// Probes the current Clash proxy exit IPv4 & country ONLY after verifying business & destination route safety.
    /// Zero direct packets: refuses immediately if Clash is stopped, in direct mode, or has an unverified route.
    static func probeCurrentExitForSetup(
        config: GuardConfig,
        dependencies: CheckDependencies = .live
    ) -> Result<SetupExitProbeResult, SetupProbeError> {
        if GuardRuntime.shared.policy == .localMetadataOnly {
            return .failure(.policyBlocked("当前处于只读元数据策略，已禁止网络探测"))
        }

        let env = dependencies.detectEnvironment(TestOverrides())
        if case .blocked(let reason) = OutboundGateEvaluator.evaluateBusinessRoute(env: env, config: config) {
            return .failure(.routeBlocked(reason))
        }
        if case .blocked(_, let reason) = OutboundGateEvaluator.evaluateDestinationRoute(host: "claude.ai", env: env, config: config) {
            return .failure(.routeBlocked(reason))
        }

        guard dependencies.isTCPPortOpen("127.0.0.1", env.proxyPort, MonotonicDeadline(timeoutMs: 1000)) else {
            return .failure(.proxyUnavailable("本地代理端口 127.0.0.1:\(env.proxyPort) 未监听，请确认 Clash 代理已启动"))
        }

        dependencies.recorder?.record(category: .exitIPTrace, host: "claude.ai")
        let claudeRes = dependencies.curlViaProxy("https://claude.ai/cdn-cgi/trace", env.proxyPort, 10, false, 2, nil, nil, nil, nil)
        var trace = (claudeRes.exitCode == 0) ? parseCloudflareTrace(claudeRes.stdout) : nil

        if trace == nil, case .allowed = OutboundGateEvaluator.evaluateDestinationRoute(host: "anthropic.com", env: env, config: config) {
            dependencies.recorder?.record(category: .exitIPTrace, host: "anthropic.com")
            let anthRes = dependencies.curlViaProxy("https://anthropic.com/cdn-cgi/trace", env.proxyPort, 10, false, 2, nil, nil, nil, nil)
            if anthRes.exitCode == 0 {
                trace = parseCloudflareTrace(anthRes.stdout)
            }
        }

        guard let parsed = trace else {
            return .failure(.probeFailed("经代理读取出口 IP 失败，请确认当前 Clash 落地节点可正常访问 claude.ai"))
        }

        if restrictedCountries.contains(parsed.country.uppercased()) {
            return .failure(.restrictedRegion(ip: parsed.ip, country: parsed.country))
        }

        return .success(SetupExitProbeResult(ip: parsed.ip, country: parsed.country, colo: parsed.colo, node: env.selectedNode))
    }

    // MARK: - Helpers

    private static func logResult(_ item: CheckItem) {
        let icon = item.status == .passed ? "PASS" : "FAIL"
        GuardLogger.shared.info("检查 #\(item.id) [\(icon)] \(item.title) | 实测=\(item.measuredValue) | 说明=\(item.detail)")
    }

    static func parseCloudflareTrace(_ text: String) -> (ip: String, country: String, colo: String)? {
        var fields: [String: String] = [:]
        for line in text.split(separator: "\n") {
            let parts = line.split(separator: "=", maxSplits: 1)
            if parts.count == 2 {
                fields[String(parts[0]).trimmingCharacters(in: .whitespaces)] = String(parts[1]).trimmingCharacters(in: .whitespaces)
            }
        }
        guard let ip = fields["ip"], isValidIPv4(ip),
              let loc = fields["loc"], !loc.isEmpty else {
            return nil
        }
        return (ip, loc.uppercased(), fields["colo"] ?? "?")
    }

    static func parseScutilProxy(_ text: String) -> (httpEnable: Bool, httpHost: String, httpPort: Int, httpsEnable: Bool, httpsHost: String, httpsPort: Int) {
        var dict: [String: String] = [:]
        for line in text.split(separator: "\n") {
            let parts = line.split(separator: ":", maxSplits: 1)
            if parts.count == 2 {
                let k = parts[0].trimmingCharacters(in: .whitespaces)
                let v = parts[1].trimmingCharacters(in: .whitespaces)
                dict[k] = v
            }
        }
        return (
            dict["HTTPEnable"] == "1",
            dict["HTTPProxy"] ?? "",
            Int(dict["HTTPPort"] ?? "") ?? 0,
            dict["HTTPSEnable"] == "1",
            dict["HTTPSProxy"] ?? "",
            Int(dict["HTTPSPort"] ?? "") ?? 0
        )
    }

    private static func isValidIPv4(_ ip: String) -> Bool {
        var addr = in_addr()
        return ip.withCString { inet_pton(AF_INET, $0, &addr) == 1 }
    }

    private static func ipv4ToUInt32(_ ip: String) -> UInt32? {
        var addr = in_addr()
        guard ip.withCString({ inet_pton(AF_INET, $0, &addr) == 1 }) else { return nil }
        return UInt32(bigEndian: addr.s_addr)
    }

    private static func ipv4(_ ip: String, isInCIDR cidr: String) -> Bool {
        let parts = cidr.split(separator: "/")
        guard parts.count == 2,
              let prefix = Int(parts[1]), prefix >= 0, prefix <= 32,
              let ipNum = ipv4ToUInt32(ip),
              let netNum = ipv4ToUInt32(String(parts[0])) else {
            return false
        }
        let mask: UInt32 = prefix == 0 ? 0 : (~UInt32(0) << (32 - prefix))
        return (ipNum & mask) == (netNum & mask)
    }

    private static var geoCacheLock = NSLock()
    private static var geoCache: [String: (country: String, isp: String?)] = [:]

    private static func knownOverseasResolverLabel(_ ip: String) -> String? {
        let lower = ip.lowercased()
        if lower.hasPrefix("2400:cb00:") || lower.hasPrefix("2606:4700:") || lower == "1.1.1.1" || lower == "1.0.0.1"
            || ipv4(ip, isInCIDR: "104.16.0.0/12")
            || ipv4(ip, isInCIDR: "172.64.0.0/13")
            || ipv4(ip, isInCIDR: "162.158.0.0/15")
            || ipv4(ip, isInCIDR: "108.162.192.0/18") {
            return "Cloudflare"
        }
        if lower.hasPrefix("2001:4860:") || lower == "8.8.8.8" || lower == "8.8.4.4"
            || ipv4(ip, isInCIDR: "74.125.0.0/16")
            || ipv4(ip, isInCIDR: "172.217.0.0/16")
            || ipv4(ip, isInCIDR: "172.253.0.0/16") {
            return "Google DNS"
        }
        return nil
    }

    private static func lookupCountryViaProxy(
        ip: String,
        env: ClashEnvironment,
        config: GuardConfig,
        dependencies: CheckDependencies
    ) -> (country: String?, isp: String?) {
        let useGeoCache = (GuardRuntime.shared.policy == .live)
        if useGeoCache {
            geoCacheLock.lock()
            if let cached = geoCache[ip] {
                geoCacheLock.unlock()
                return (cached.country, cached.isp)
            }
            geoCacheLock.unlock()
        }

        func store(_ country: String, _ isp: String?) -> (String?, String?) {
            if useGeoCache {
                geoCacheLock.lock()
                geoCache[ip] = (country, isp)
                geoCacheLock.unlock()
            }
            return (country, isp)
        }

        // Per-host fallback gating: ip-api.com -> ipinfo.io -> ipwho.is
        if case .allowed = OutboundGateEvaluator.evaluateDestinationRoute(host: "ip-api.com", env: env, config: config) {
            dependencies.recorder?.record(category: .geoLookup, host: "ip-api.com")
            let res = dependencies.curlViaProxy(
                "http://ip-api.com/json/\(ip)?fields=status,countryCode,isp",
                env.proxyPort,
                8,
                true,
                2,
                nil,
                nil,
                nil,
                nil
            )
            if res.exitCode == 0,
               let data = res.stdout.data(using: .utf8),
               let json = try? JSONSerialization.jsonObject(with: data) as? [String: Any],
               (json["status"] as? String) == "success",
               let cc = json["countryCode"] as? String {
                return store(cc.uppercased(), json["isp"] as? String)
            }
        }

        if case .allowed = OutboundGateEvaluator.evaluateDestinationRoute(host: "ipinfo.io", env: env, config: config) {
            dependencies.recorder?.record(category: .geoLookup, host: "ipinfo.io")
            let res2 = dependencies.curlViaProxy(
                "https://ipinfo.io/\(ip)/country",
                env.proxyPort,
                8,
                false,
                2,
                nil,
                nil,
                nil,
                nil
            )
            if res2.exitCode == 0 {
                let cc = res2.stdout.trimmingCharacters(in: .whitespacesAndNewlines).uppercased()
                if cc.count == 2 { return store(cc, nil) }
            }
        }

        if case .allowed = OutboundGateEvaluator.evaluateDestinationRoute(host: "ipwho.is", env: env, config: config) {
            dependencies.recorder?.record(category: .geoLookup, host: "ipwho.is")
            let res3 = dependencies.curlViaProxy(
                "https://ipwho.is/\(ip)",
                env.proxyPort,
                8,
                false,
                1,
                nil,
                nil,
                nil,
                nil
            )
            if res3.exitCode == 0,
               let data = res3.stdout.data(using: .utf8),
               let json = try? JSONSerialization.jsonObject(with: data) as? [String: Any],
               let cc = json["country_code"] as? String, cc.count == 2 {
                return store(cc.uppercased(), nil)
            }
        }

        return (nil, nil)
    }

    static func extractGlobalIPv6Addresses(from ifconfigText: String) -> [String] {
        var result: [String] = []
        for rawLine in ifconfigText.split(separator: "\n") {
            let line = rawLine.trimmingCharacters(in: .whitespaces)
            guard line.hasPrefix("inet6 ") else { continue }
            let parts = line.split(whereSeparator: { $0.isWhitespace })
            guard parts.count >= 2 else { continue }
            var addr = String(parts[1])
            if let pct = addr.firstIndex(of: "%") {
                addr = String(addr[..<pct])
            }
            if let slash = addr.firstIndex(of: "/") {
                addr = String(addr[..<slash])
            }
            var addr6 = in6_addr()
            guard addr.withCString({ inet_pton(AF_INET6, $0, &addr6) == 1 }) else { continue }
            if IPMasker.isLocalOrPrivateIPv6(addr6) { continue }
            result.append(addr)
        }
        return result
    }
}

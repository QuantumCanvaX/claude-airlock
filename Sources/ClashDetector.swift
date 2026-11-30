import Darwin
import Foundation

enum RuleMatchResult: Equatable {
    case matched(target: String)
    case indeterminate(ruleType: String, payload: String)
    case noMatch
}

enum ClashDetector {
    static func detect(
        overrides: TestOverrides = TestOverrides(),
        deadline: MonotonicDeadline? = nil
    ) -> ClashEnvironment {
        var env = ClashEnvironment()
        let home = FileManager.default.homeDirectoryForCurrentUser.path
        let fm = FileManager.default

        let vergeDir = "\(home)/Library/Application Support/io.github.clash-verge-rev.clash-verge-rev"
        let partyDir = "\(home)/Library/Application Support/mihomo-party"

        env.luluInstalled = fm.fileExists(atPath: "/Applications/LuLu.app")

        // 1. Detect running core, GUI, and LuLu firewall processes via whitelisted read-only metadata
        var runningVerge = false
        var runningParty = false
        let ps = ShellHelper.runMetadata(executable: "/bin/ps", arguments: ["-axww", "-o", "pid=,args="], timeoutSeconds: 4)
        if ps.exitCode == 0 {
            for line in ps.stdout.split(separator: "\n") {
                let trimmed = line.trimmingCharacters(in: .whitespaces)
                guard !trimmed.isEmpty else { continue }
                let parts = trimmed.split(maxSplits: 1, whereSeparator: { $0.isWhitespace })
                guard parts.count >= 2, let pid = Int32(parts[0]) else { continue }
                let cmdline = String(parts[1])
                let lower = cmdline.lowercased()

                if !overrides.forceClashStopped {
                    if lower.contains("verge-mihomo") || lower.contains("/clash-verge") || lower.contains("clash verge.app") {
                        runningVerge = true
                    }
                    if lower.contains("mihomo party.app") || lower.contains("mihomo-party") {
                        runningParty = true
                    }
                    if lower.contains("verge-mihomo") || lower.contains("/mihomo ") || lower.hasSuffix("/mihomo") || lower.contains("clash-meta") {
                        env.coreRunning = true
                        env.corePid = pid
                        if lower.contains("verge-mihomo") {
                            env.coreProcessName = "verge-mihomo"
                        } else if lower.contains("clash-meta") {
                            env.coreProcessName = "clash-meta"
                        } else {
                            env.coreProcessName = "mihomo"
                        }
                    }
                    if lower.contains("/clash-verge") || lower.contains("clash verge.app") || lower.contains("mihomo party.app") {
                        env.guiRunning = true
                    }
                }

                if !overrides.forceLuLuStopped {
                    if lower.contains("com.objective-see.lulu.extension") {
                        env.luluExtensionRunning = true
                        env.luluExtensionPid = pid
                    }
                    if lower.contains("/lulu.app/contents/macos/lulu") {
                        env.luluAppRunning = true
                        env.luluAppPid = pid
                    }
                }
            }
        }

        // Prefer actively running Clash client when both config directories exist on disk
        if runningParty && !runningVerge {
            env.clientType = .mihomoParty
            env.configDir = partyDir
        } else if runningVerge {
            env.clientType = .clashVergeRev
            env.configDir = vergeDir
        } else if fm.fileExists(atPath: vergeDir) || fm.fileExists(atPath: "/Applications/Clash Verge.app") {
            env.clientType = .clashVergeRev
            env.configDir = vergeDir
        } else if fm.fileExists(atPath: partyDir) || fm.fileExists(atPath: "/Applications/Mihomo Party.app") {
            env.clientType = .mihomoParty
            env.configDir = partyDir
        }

        // 2. Detect proxy port and external controller (read-only YAML parsing)
        if env.clientType == .clashVergeRev {
            let clashYamlPath = "\(env.configDir)/clash-verge.yaml"
            let configYamlPath = "\(env.configDir)/config.yaml"
            let vergeYamlPath = "\(env.configDir)/verge.yaml"

            let clashText = (try? String(contentsOfFile: clashYamlPath, encoding: .utf8)) ?? ""
            let configText = (try? String(contentsOfFile: configYamlPath, encoding: .utf8)) ?? ""
            let vergeText = (try? String(contentsOfFile: vergeYamlPath, encoding: .utf8)) ?? ""

            if let port = extractInt(key: "mixed-port", from: clashText)
                ?? extractInt(key: "mixed-port", from: configText)
                ?? extractInt(key: "verge_mixed_port", from: vergeText) {
                env.proxyPort = port
            }

            let uid = getuid()
            let serviceSock = "/var/run/clash-verge-service/users/\(uid)/verge-mihomo.sock"
            if fm.fileExists(atPath: serviceSock) {
                env.controller = .unixSocket(serviceSock)
            } else if let unixPath = extractString(key: "external-controller-unix", from: clashText)
                        ?? extractString(key: "external-controller-unix", from: configText),
                      !unixPath.isEmpty, fm.fileExists(atPath: unixPath) {
                env.controller = .unixSocket(unixPath)
            } else if let tcp = extractString(key: "external-controller", from: clashText)
                        ?? extractString(key: "external-controller", from: configText),
                      let parsed = parseHostPort(tcp) {
                let secret = extractString(key: "secret", from: clashText)
                    ?? extractString(key: "secret", from: configText)
                env.controller = .tcp(host: parsed.0, port: parsed.1, secret: secret)
            }

            let profilesPath = "\(env.configDir)/profiles.yaml"
            if let profilesText = try? String(contentsOfFile: profilesPath, encoding: .utf8) {
                let parsed = parseVergeProfiles(profilesText)
                env.currentProfileUID = parsed.uid
                env.currentProfileName = parsed.name
                env.currentProfileHost = parsed.host
                env.currentProfileURL = parsed.url
                env.availableProfiles = parsed.profiles
            }

            let dnsInfo = extractDNSListen(from: clashText)
            env.dnsEnabled = dnsInfo.enabled
            env.dnsListenHost = dnsInfo.host
            env.dnsListenPort = dnsInfo.port

            env.subscriptionProxyNames = extractProxyNames(from: clashText)
        } else if env.clientType == .mihomoParty {
            let configYamlPath = "\(env.configDir)/work/config.yaml"
            let altConfigYamlPath = "\(env.configDir)/config.yaml"
            let cfgText = (try? String(contentsOfFile: configYamlPath, encoding: .utf8))
                ?? (try? String(contentsOfFile: altConfigYamlPath, encoding: .utf8)) ?? ""

            if let port = extractInt(key: "mixed-port", from: cfgText) {
                env.proxyPort = port
            }
            let dnsInfo = extractDNSListen(from: cfgText)
            env.dnsEnabled = dnsInfo.enabled
            env.dnsListenHost = dnsInfo.host
            env.dnsListenPort = dnsInfo.port
            if fm.fileExists(atPath: "/tmp/mihomo-party.sock") {
                env.controller = .unixSocket("/tmp/mihomo-party.sock")
            } else if let tcp = extractString(key: "external-controller", from: cfgText),
                      let parsed = parseHostPort(tcp) {
                let secret = extractString(key: "secret", from: cfgText)
                env.controller = .tcp(host: parsed.0, port: parsed.1, secret: secret)
            }

            let profilePath = "\(env.configDir)/profile.yaml"
            if let profileText = try? String(contentsOfFile: profilePath, encoding: .utf8) {
                let parsed = parseVergeProfiles(profileText)
                env.currentProfileUID = parsed.uid
                env.currentProfileName = parsed.name
                env.currentProfileHost = parsed.host
                env.currentProfileURL = parsed.url
                env.availableProfiles = parsed.profiles
            }
            env.subscriptionProxyNames = extractProxyNames(from: cfgText)
        }

        // Validate loopback & non-17897 compliance for proxy, DNS, and controller endpoints
        validateLocalEndpointSafety(env: &env)

        // 3. Query live Mihomo controller ONLY if policy permits network connections and endpoint is verified local
        let policy = GuardRuntime.shared.policy
        if policy != .localMetadataOnly && env.coreRunning && env.controller != .none && env.controllerVerifiedLocal && env.unsafeEndpointReason == nil {
            let effDeadline = deadline ?? MonotonicDeadline(timeoutMs: 3000)
            if let cfgData = ShellHelper.fastQueryController(endpoint: env.controller, path: "/configs", deadline: effDeadline),
               let json = try? JSONSerialization.jsonObject(with: cfgData) as? [String: Any] {
                if let port = json["mixed-port"] as? Int, port > 0 {
                    env.proxyPort = port
                }
                if let mode = json["mode"] as? String {
                    env.mode = mode.lowercased()
                }
                if let ipv6 = json["ipv6"] as? Bool {
                    env.coreIPv6 = ipv6
                }
                if let tun = json["tun"] as? [String: Any], let enable = tun["enable"] as? Bool {
                    env.tunEnabled = enable
                }
            }
            validateLocalEndpointSafety(env: &env)
            if env.unsafeEndpointReason == nil {
                resolveEffectiveRoute(env: &env, deadline: effDeadline)
            }
        }

        // Apply self-test overrides if present
        if let overrideUID = overrides.overrideProfileUID {
            env.currentProfileUID = overrideUID
        }
        if let overrideName = overrides.overrideProfileName {
            env.currentProfileName = overrideName
        }
        if let overrideNode = overrides.overrideSelectedNode {
            env.selectedNode = overrideNode
            let upper = overrideNode.uppercased()
            if upper == "DIRECT" || upper == "REJECT" {
                env.selectedNodeType = (upper == "DIRECT") ? "Direct" : "Reject"
                let denied = RouteResolutionStatus.denied(reason: "节点被覆盖为 \(overrideNode)")
                env.businessRouteStatus = denied
                for host in ClashEnvironment.allRequiredHosts {
                    env.destinationRoutes[host] = denied
                }
            }
        }

        return env
    }

    static func validateLocalEndpointSafety(env: inout ClashEnvironment) {
        var issues: [String] = []
        if env.proxyPort == Int(LocalGateProxy.defaultPort) {
            issues.append("Clash 代理端口 \(env.proxyPort) 与本地门禁端口 17897 冲突")
        }
        if env.dnsEnabled {
            if !ShellHelper.isLoopbackHost(env.dnsListenHost) {
                issues.append("Clash DNS 监听地址非本机回环（\(env.dnsListenHost):\(env.dnsListenPort)）")
            } else if env.dnsListenPort == Int(LocalGateProxy.defaultPort) {
                issues.append("Clash DNS 端口与本地门禁端口 17897 冲突")
            }
        }
        switch env.controller {
        case .unixSocket(let path):
            env.controllerVerifiedLocal = !path.isEmpty
        case .tcp(let host, let port, _):
            if ShellHelper.isLoopbackHost(host) && port != Int(LocalGateProxy.defaultPort) {
                env.controllerVerifiedLocal = true
            } else {
                env.controllerVerifiedLocal = false
                issues.append("Clash 外部控制器非本机回环或与 17897 冲突（\(host):\(port)）")
            }
        case .none:
            env.controllerVerifiedLocal = false
        }
        env.unsafeEndpointReason = issues.isEmpty ? nil : issues.joined(separator: "；")
    }

    /// Dynamically resolves the explicit three-state route for ALL 7 required destinations
    /// (3 business + 4 auxiliary). NEVER falls back to GLOBAL in Rule mode, NEVER makes do
    /// with a single domain, and rejects missing /proxies entries or proxy-group cycles.
    static func resolveEffectiveRoute(
        env: inout ClashEnvironment,
        proxiesMap providedProxies: [String: [String: Any]]? = nil,
        rules providedRules: [[String: Any]]? = nil,
        queryController: ((_ endpoint: ControllerEndpoint, _ path: String, _ deadline: MonotonicDeadline?) -> Data?)? = nil,
        deadline: MonotonicDeadline? = nil
    ) {
        // Always reset derived routing state so stale values can never persist across ticks
        env.selectedNode = nil
        env.selectedNodeType = nil
        env.selectedNodeDialerProxy = nil
        env.ruleRouteWarning = nil
        env.destinationRoutes = [:]
        env.businessRouteStatus = .unverified(reason: "尚未完成路由解析")

        func setAllDestinations(_ status: RouteResolutionStatus) {
            for host in ClashEnvironment.allRequiredHosts {
                env.destinationRoutes[host] = status
            }
        }

        guard let mode = env.mode?.lowercased(), !mode.isEmpty else {
            let s = RouteResolutionStatus.unverified(reason: "无法读取 Clash 运行模式 (mode == nil)")
            env.businessRouteStatus = s
            setAllDestinations(s)
            return
        }

        if mode == "direct" {
            let s = RouteResolutionStatus.denied(reason: "Clash 处于直连模式 (direct)")
            env.businessRouteStatus = s
            env.selectedNode = "DIRECT"
            env.selectedNodeType = "Direct"
            setAllDestinations(s)
            return
        }

        guard mode == "global" || mode == "rule" else {
            let s = RouteResolutionStatus.unverified(reason: "不支持的 Clash 运行模式：\(mode)")
            env.businessRouteStatus = s
            setAllDestinations(s)
            return
        }

        let fetcher = queryController ?? { ep, path, dl in
            ShellHelper.fastQueryController(endpoint: ep, path: path, deadline: dl)
        }

        let proxiesMap: [String: [String: Any]]
        if let providedProxies {
            proxiesMap = providedProxies
        } else {
            guard let proxiesData = fetcher(env.controller, "/proxies", deadline),
                  let proxiesRoot = try? JSONSerialization.jsonObject(with: proxiesData) as? [String: Any],
                  let map = proxiesRoot["proxies"] as? [String: [String: Any]] else {
                let s = RouteResolutionStatus.unverified(reason: "无法读取或解析 Clash /proxies 接口")
                env.businessRouteStatus = s
                setAllDestinations(s)
                return
            }
            proxiesMap = map
        }

        if mode == "global" {
            let res = resolveChainToLeaf(entryGroup: "GLOBAL", proxiesMap: proxiesMap)
            env.effectiveRouteGroup = "GLOBAL"
            env.businessRouteStatus = res.status
            env.selectedNode = res.leafNode
            env.selectedNodeType = res.leafType
            env.selectedNodeDialerProxy = res.dialerProxy
            setAllDestinations(res.status)
            return
        }

        // mode == "rule": NEVER fall back to GLOBAL if /rules is unavailable or malformed
        let rules: [[String: Any]]
        if let providedRules {
            rules = providedRules
        } else {
            guard let rulesData = fetcher(env.controller, "/rules", deadline),
                  let rulesRoot = try? JSONSerialization.jsonObject(with: rulesData) as? [String: Any],
                  let parsedRules = rulesRoot["rules"] as? [[String: Any]] else {
                let reason = "Rule 模式下无法读取或解析 /rules（禁止回退 GLOBAL）"
                let s = RouteResolutionStatus.unverified(reason: reason)
                env.businessRouteStatus = s
                env.ruleRouteWarning = reason
                setAllDestinations(s)
                return
            }
            rules = parsedRules
        }

        // Explicitly resolve ALL 7 required destinations
        var resolvedLeafDetails: [String: (status: RouteResolutionStatus, group: String, leafNode: String?, leafType: String?, dialerProxy: String?)] = [:]
        for host in ClashEnvironment.allRequiredHosts {
            let matchRes = matchClashRuleTarget(domain: host, rules: rules)
            switch matchRes {
            case .matched(let target):
                let chain = resolveChainToLeaf(entryGroup: target, proxiesMap: proxiesMap)
                env.destinationRoutes[host] = chain.status
                resolvedLeafDetails[host] = (chain.status, target, chain.leafNode, chain.leafType, chain.dialerProxy)
            case .indeterminate(let ruleType, let payload):
                let reason = "Rule 模式存在无法静态判定的前序规则 \(ruleType)(\(payload))，无法确认 \(host) 路由"
                let s = RouteResolutionStatus.unverified(reason: reason)
                env.destinationRoutes[host] = s
                resolvedLeafDetails[host] = (s, "", nil, nil, nil)
            case .noMatch:
                let reason = "Rule 模式未匹配到 \(host) 的规则"
                let s = RouteResolutionStatus.unverified(reason: reason)
                env.destinationRoutes[host] = s
                resolvedLeafDetails[host] = (s, "", nil, nil, nil)
            }
        }

        // Evaluate all 3 business domains jointly (never make do with a single matched domain)
        var verifiedBusiness: [(host: String, leaf: String, group: String, leafType: String?, dialer: String?)] = []
        for host in ClashEnvironment.businessHosts {
            guard let detail = resolvedLeafDetails[host] else {
                let reason = "业务域名 \(host) 路由解析缺失"
                env.businessRouteStatus = .unverified(reason: reason)
                env.ruleRouteWarning = reason
                return
            }
            switch detail.status {
            case .unverified(let reason):
                env.businessRouteStatus = .unverified(reason: reason)
                env.ruleRouteWarning = reason
                return
            case .denied(let reason):
                env.businessRouteStatus = .denied(reason: reason)
                env.ruleRouteWarning = reason
                env.selectedNode = detail.leafNode
                env.selectedNodeType = detail.leafType
                return
            case .verified(let leaf, let group, let dialer):
                verifiedBusiness.append((host, leaf, group, detail.leafType, dialer))
            }
        }

        let uniqueLeaves = Set(verifiedBusiness.map(\.leaf))
        if uniqueLeaves.count != 1 {
            let breakdown = verifiedBusiness.map { "\($0.host) → \($0.leaf)" }.joined(separator: "，")
            let warn = "Rule 模式下路由分裂：\(breakdown)"
            env.businessRouteStatus = .denied(reason: warn)
            env.ruleRouteWarning = warn
            env.effectiveRouteGroup = verifiedBusiness.first?.group ?? "RULE"
            env.selectedNode = verifiedBusiness.first?.leaf
            return
        }

        let first = verifiedBusiness[0]
        env.effectiveRouteGroup = first.group
        env.selectedNode = first.leaf
        env.selectedNodeType = first.leafType
        env.selectedNodeDialerProxy = first.dialer
        env.businessRouteStatus = .verified(leafNode: first.leaf, routeGroup: first.group, dialerProxy: first.dialer)
    }

    static func resolveChainToLeaf(
        entryGroup: String,
        proxiesMap: [String: [String: Any]]
    ) -> (status: RouteResolutionStatus, leafNode: String?, leafType: String?, dialerProxy: String?) {
        var currentName = entryGroup
        var visited: Set<String> = []

        for _ in 0..<16 {
            if visited.contains(currentName) {
                return (
                    .denied(reason: "代理策略组存在循环引用：\(currentName)"),
                    nil,
                    nil,
                    nil
                )
            }
            visited.insert(currentName)

            let upper = currentName.uppercased()
            if upper == "DIRECT" {
                return (.denied(reason: "路由命中直连 (DIRECT)"), "DIRECT", "Direct", nil)
            }
            if upper == "REJECT" || upper == "REJECT-DROP" {
                return (.denied(reason: "路由命中拒绝 (\(currentName))"), currentName, "Reject", nil)
            }

            guard let info = proxiesMap[currentName] else {
                return (
                    .unverified(reason: "策略项「\(currentName)」在 /proxies 中缺失映射"),
                    nil,
                    nil,
                    nil
                )
            }

            let typeStr = (info["type"] as? String) ?? ""
            if ["URLTest", "Fallback", "LoadBalance"].contains(typeStr) {
                return (
                    .denied(reason: "路径经过动态策略组「\(currentName) (\(typeStr))」，节点可能自动漂移"),
                    currentName,
                    typeStr,
                    nil
                )
            }

            if let now = info["now"] as? String, !now.isEmpty {
                currentName = now
                continue
            }

            if typeStr == "Selector" || CheckEngine.nonLeafNodeTypes.contains(typeStr) {
                return (
                    .unverified(reason: "策略项「\(currentName)」(\(typeStr)) 未指向具体固定叶子节点"),
                    nil,
                    typeStr,
                    nil
                )
            }

            // Reached concrete leaf node; validate optional dialer-proxy if present
            let dialer = info["dialer-proxy"] as? String
            if let dialer, !dialer.isEmpty {
                if visited.contains(dialer) {
                    return (.denied(reason: "链式代理 dialer-proxy 存在循环引用：\(dialer)"), nil, nil, nil)
                }
                let dialerCheck = resolveChainToLeaf(entryGroup: dialer, proxiesMap: proxiesMap)
                switch dialerCheck.status {
                case .verified:
                    break
                case .unverified(let r):
                    return (.unverified(reason: "链式前置代理「\(dialer)」未验证：\(r)"), nil, nil, nil)
                case .denied(let r):
                    return (.denied(reason: "链式前置代理「\(dialer)」非法：\(r)"), nil, nil, nil)
                }
            }

            return (
                .verified(leafNode: currentName, routeGroup: entryGroup, dialerProxy: dialer),
                currentName,
                typeStr,
                dialer
            )
        }

        return (.denied(reason: "代理策略组嵌套深度超过上限（可能存在循环）：\(currentName)"), nil, nil, nil)
    }

    /// Conservative static rule evaluator.
    /// Any preceding rule type that cannot be statically evaluated against a domain returns `.indeterminate`.
    static func matchClashRuleTarget(domain: String, rules: [[String: Any]]) -> RuleMatchResult {
        let lowerDomain = domain.lowercased()
        for rule in rules {
            guard let rawType = rule["type"] as? String,
                  let proxy = rule["proxy"] as? String else {
                return .indeterminate(ruleType: "MALFORMED", payload: "")
            }
            let type = rawType.trimmingCharacters(in: .whitespacesAndNewlines).uppercased()
            let payload = ((rule["payload"] as? String) ?? "").trimmingCharacters(in: .whitespacesAndNewlines).lowercased()

            switch type {
            case "DOMAIN":
                if lowerDomain == payload { return .matched(target: proxy) }
            case "DOMAIN-SUFFIX":
                if lowerDomain == payload || lowerDomain.hasSuffix(".\(payload)") { return .matched(target: proxy) }
            case "DOMAIN-KEYWORD":
                if !payload.isEmpty && lowerDomain.contains(payload) { return .matched(target: proxy) }
            case "MATCH", "FINAL":
                return .matched(target: proxy)
            default:
                // Conservative fail-closed: cannot statically prove this preceding rule doesn't match `domain`
                return .indeterminate(ruleType: type, payload: payload)
            }
        }
        return .noMatch
    }

    private static func extractInt(key: String, from text: String) -> Int? {
        guard let str = extractString(key: key, from: text) else { return nil }
        return Int(str)
    }

    private static func extractString(key: String, from text: String) -> String? {
        for rawLine in text.split(separator: "\n", omittingEmptySubsequences: false) {
            let line = String(rawLine)
            if line.hasPrefix(" ") || line.hasPrefix("\t") || line.hasPrefix("#") { continue }
            guard let colon = line.firstIndex(of: ":") else { continue }
            let k = line[..<colon].trimmingCharacters(in: .whitespaces)
            if k == key {
                let v = line[line.index(after: colon)...]
                    .trimmingCharacters(in: .whitespacesAndNewlines)
                    .trimmingCharacters(in: CharacterSet(charactersIn: "'\""))
                return v
            }
        }
        return nil
    }

    private static func parseHostPort(_ value: String) -> (String, Int)? {
        let cleaned = value.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !cleaned.isEmpty, let colon = cleaned.lastIndex(of: ":") else { return nil }
        let hostRaw = String(cleaned[..<colon])
        let portStr = String(cleaned[cleaned.index(after: colon)...])
        guard let port = Int(portStr), port > 0 else { return nil }
        let host = (hostRaw.isEmpty || hostRaw == "0.0.0.0") ? "127.0.0.1" : hostRaw
        return (host, port)
    }

    /// Pure local read-only helper that returns all selectable subscription profiles from Clash Verge Rev / Mihomo Party.
    static func readAvailableProfiles(preferredClient: ClashClientType = .unknown) -> [ClashProfileInfo] {
        let home = FileManager.default.homeDirectoryForCurrentUser.path
        let fm = FileManager.default
        let vergeProfiles = "\(home)/Library/Application Support/io.github.clash-verge-rev.clash-verge-rev/profiles.yaml"
        let partyProfiles = "\(home)/Library/Application Support/mihomo-party/profile.yaml"

        let candidates: [String] = (preferredClient == .mihomoParty)
            ? [partyProfiles, vergeProfiles]
            : [vergeProfiles, partyProfiles]

        for path in candidates {
            if fm.fileExists(atPath: path),
               let text = try? String(contentsOfFile: path, encoding: .utf8) {
                let parsed = parseVergeProfiles(text).profiles
                if !parsed.isEmpty {
                    return parsed
                }
            }
        }
        return []
    }

    /// Reads current UID, profile name, host, in-memory subscription URL (masked before any log or UI display),
    /// and the full list of selectable Clash subscription profiles (excluding internal merge/script/rules/proxies/groups items).
    static func parseVergeProfiles(_ text: String) -> (uid: String?, name: String?, host: String?, url: String?, profiles: [ClashProfileInfo]) {
        let currentUID = extractString(key: "current", from: text)
        let auxTypes: Set<String> = ["merge", "script", "rules", "proxies", "groups"]

        struct RawProfileItem {
            var uid: String
            var type: String = ""
            var name: String = ""
            var host: String = ""
            var url: String = ""
        }

        func leadingSpacesCount(_ s: String) -> Int {
            var count = 0
            for ch in s {
                if ch == " " { count += 1 }
                else if ch == "\t" { count += 2 }
                else { break }
            }
            return count
        }

        var rawItems: [RawProfileItem] = []
        var active: RawProfileItem? = nil
        var itemIndent: Int = 0
        var ignoredNestedIndent: Int? = nil

        func flushActive() {
            if let item = active, !item.uid.isEmpty {
                rawItems.append(item)
            }
            active = nil
            ignoredNestedIndent = nil
        }

        for rawLine in text.split(separator: "\n", omittingEmptySubsequences: false) {
            let line = String(rawLine)
            let trimmed = line.trimmingCharacters(in: .whitespaces)
            if trimmed.isEmpty || trimmed.hasPrefix("#") { continue }

            let indent = leadingSpacesCount(line)

            if (trimmed.hasPrefix("- uid:") || trimmed.hasPrefix("- id:")) && (active == nil || indent <= itemIndent) {
                flushActive()
                let val = trimmed.split(separator: ":", maxSplits: 1).last?
                    .trimmingCharacters(in: .whitespaces)
                    .trimmingCharacters(in: CharacterSet(charactersIn: "'\"")) ?? ""
                active = RawProfileItem(uid: val)
                itemIndent = indent
                ignoredNestedIndent = nil
                continue
            }

            guard active != nil else { continue }

            // Exited items sequence into another top-level YAML key
            if indent < itemIndent || (indent == itemIndent && !trimmed.hasPrefix("-")) {
                flushActive()
                continue
            }
            // Another sequence item at same indent without leading uid/id
            if indent == itemIndent && trimmed.hasPrefix("- ") {
                flushActive()
                continue
            }

            // Skip nested blocks like selected:, extra:, option:
            if let nestedKeyIndent = ignoredNestedIndent {
                if indent > nestedKeyIndent || (indent == nestedKeyIndent && trimmed.hasPrefix("-")) {
                    continue
                } else {
                    ignoredNestedIndent = nil
                }
            }

            guard !trimmed.hasPrefix("-"), let colon = trimmed.firstIndex(of: ":") else { continue }
            let key = String(trimmed[..<colon]).trimmingCharacters(in: .whitespaces)
            let valRaw = String(trimmed[trimmed.index(after: colon)...]).trimmingCharacters(in: .whitespacesAndNewlines)

            if valRaw.isEmpty {
                ignoredNestedIndent = indent
                continue
            }

            let val = valRaw.trimmingCharacters(in: CharacterSet(charactersIn: "'\""))
            switch key {
            case "type":
                active?.type = val.lowercased()
            case "name":
                if !val.isEmpty && val != "null" {
                    active?.name = val
                }
            case "url":
                if !val.isEmpty && val != "null" {
                    active?.url = val
                    if let parsedHost = URLComponents(string: val)?.host ?? URL(string: val)?.host, !parsedHost.isEmpty {
                        active?.host = parsedHost
                    }
                }
            default:
                break
            }
        }
        flushActive()

        var profiles: [ClashProfileInfo] = []
        for item in rawItems {
            let isCurrent = (currentUID != nil && item.uid == currentUID)
            if auxTypes.contains(item.type) && !isCurrent {
                continue
            }
            let isSelectable = item.type == "remote" || item.type == "local" || !item.url.isEmpty || !item.name.isEmpty || isCurrent
            guard isSelectable else { continue }
            profiles.append(ClashProfileInfo(
                uid: item.uid,
                name: item.name,
                host: item.host,
                url: item.url,
                isCurrent: isCurrent
            ))
        }

        guard let currentUID, !currentUID.isEmpty else {
            return (nil, nil, nil, nil, profiles)
        }
        let currentItem = rawItems.first(where: { $0.uid == currentUID })
        let foundName = (currentItem?.name.isEmpty == false) ? currentItem?.name : nil
        let foundHost = (currentItem?.host.isEmpty == false) ? currentItem?.host : nil
        let foundURL = (currentItem?.url.isEmpty == false) ? currentItem?.url : nil
        return (currentUID, foundName, foundHost, foundURL, profiles)
    }

    private static func extractDNSListen(from yaml: String) -> (enabled: Bool, host: String, port: Int) {
        var inDNS = false
        var enabled = false
        var host = "127.0.0.1"
        var port = 53
        for rawLine in yaml.split(separator: "\n", omittingEmptySubsequences: false) {
            let line = String(rawLine)
            if !line.hasPrefix(" ") && !line.hasPrefix("\t") && !line.hasPrefix("#") && line.contains(":") {
                let topKey = line.split(separator: ":", maxSplits: 1).first?.trimmingCharacters(in: .whitespaces) ?? ""
                inDNS = (topKey == "dns")
                continue
            }
            if inDNS {
                let trimmed = line.trimmingCharacters(in: .whitespaces)
                if trimmed.hasPrefix("enable:") {
                    let v = trimmed.dropFirst("enable:".count).trimmingCharacters(in: .whitespaces).lowercased()
                    enabled = (v == "true")
                } else if trimmed.hasPrefix("listen:") {
                    let v = trimmed.dropFirst("listen:".count)
                        .trimmingCharacters(in: .whitespaces)
                        .trimmingCharacters(in: CharacterSet(charactersIn: "'\""))
                    if let parsed = parseHostPort(v) {
                        host = parsed.0
                        port = parsed.1
                    }
                }
            }
        }
        return (enabled, host, port)
    }

    private static func extractProxyNames(from yaml: String) -> [String] {
        var inProxies = false
        var names: [String] = []
        for rawLine in yaml.split(separator: "\n", omittingEmptySubsequences: false) {
            let line = String(rawLine)
            if !line.hasPrefix(" ") && !line.hasPrefix("\t") && !line.hasPrefix("-") && !line.hasPrefix("#") && line.contains(":") {
                let topKey = line.split(separator: ":", maxSplits: 1).first?.trimmingCharacters(in: .whitespaces) ?? ""
                inProxies = (topKey == "proxies")
                continue
            }
            if inProxies {
                let trimmed = line.trimmingCharacters(in: .whitespaces)
                if trimmed.hasPrefix("- name:") {
                    let name = trimmed.dropFirst("- name:".count)
                        .trimmingCharacters(in: .whitespaces)
                        .trimmingCharacters(in: CharacterSet(charactersIn: "'\""))
                    if !name.isEmpty { names.append(name) }
                }
            }
        }
        return names
    }
}

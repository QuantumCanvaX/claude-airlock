import AppKit
import SwiftUI
import UserNotifications

// MARK: - ViewModel

@MainActor
final class GuardViewModel: ObservableObject {
    @Published var config: GuardConfig
    @Published var env: ClashEnvironment = ClashEnvironment()
    @Published var items: [CheckItem]
    @Published var isChecking: Bool = false
    @Published var sessionState: GuardSessionState = .idle
    @Published var showSettings: Bool = false
    @Published var settingsDraft: GuardConfig
    @Published var settingsMinScoreText: String = "85"
    @Published var settingsMaxLatencyText: String = "6000"
    @Published var revealSubscriptionURL: Bool = false
    @Published var availableClashProfiles: [ClashProfileInfo] = []
    @Published var showManualSubscriptionForm: Bool = false
    @Published var manualSubURL: String = ""
    @Published var manualSubHost: String = ""
    @Published var manualSubName: String = ""
    @Published var manualSubUID: String = ""
    @Published var isProbingExitForSetup: Bool = false
    @Published var setupProbeMessage: String? = nil
    @Published var setupProbeIsError: Bool = false
    @Published var lastErrorBanner: String? = nil
    @Published var needsAppManagementPermission: Bool = false
    @Published var isOriginalClaudeLocked: Bool = ClaudeAppLock.isLocked()
    @Published var expandedItemIDs: Set<Int> = []
    @Published var hoveredItemID: Int? = nil
    @Published var hoveredControlID: String? = nil

    private let processGuard = ProcessGuard()
    let isPreviewMode: Bool

    init(isPreviewMode: Bool = false) {
        self.isPreviewMode = isPreviewMode
        let loaded = isPreviewMode ? GuardConfig() : GuardConfig.load()
        self.config = loaded
        self.settingsDraft = loaded
        self.settingsMinScoreText = String(Int(loaded.minScore))
        self.settingsMaxLatencyText = String(loaded.maxLatencyMs)
        self.items = CheckItem.initialChecklist(config: loaded)

        guard !isPreviewMode else { return }

        processGuard.onSessionsChanged = { [weak self] sessions in
            Task { @MainActor [weak self] in
                guard let self else { return }
                if sessions.isEmpty {
                    if case .running = self.sessionState {
                        self.sessionState = .idle
                    }
                } else {
                    if case .running(_, let lastCheck, let lastIP) = self.sessionState {
                        self.sessionState = .running(sessions: sessions, lastCheckAt: lastCheck, lastIP: lastIP)
                    } else {
                        self.sessionState = .running(sessions: sessions, lastCheckAt: Date(), lastIP: self.config.expectedIP)
                    }
                }
            }
        }

        processGuard.onWatchdogCheckPassed = { [weak self] time, ip in
            Task { @MainActor [weak self] in
                guard let self else { return }
                if case .running(let sessions, _, _) = self.sessionState {
                    self.sessionState = .running(sessions: sessions, lastCheckAt: time, lastIP: ip)
                }
            }
        }

        processGuard.onWatchdogAlertAndKilled = { [weak self] reason in
            Task { @MainActor [weak self] in
                guard let self else { return }
                self.sessionState = .stoppedWithAlert(reason: reason, at: Date())
                self.lastErrorBanner = reason
            }
        }

        processGuard.onLockStateChanged = { [weak self] locked, permDenied in
            Task { @MainActor [weak self] in
                guard let self else { return }
                self.isOriginalClaudeLocked = locked
                if permDenied {
                    self.needsAppManagementPermission = true
                }
            }
        }

        processGuard.onRogueProcessIntercepted = { [weak self] reason in
            Task { @MainActor [weak self] in
                guard let self else { return }
                self.lastErrorBanner = reason
            }
        }

        UNUserNotificationCenter.current().requestAuthorization(options: [.alert, .sound]) { _, _ in }
        processGuard.startBackgroundProtection()
    }

    var isDarkMode: Bool {
        config.themeMode == .dark
    }

    func toggleThemeMode() {
        setThemeMode(isDarkMode ? .light : .dark)
    }

    func setThemeMode(_ mode: AppThemeMode) {
        config.themeMode = mode
        if !isPreviewMode {
            config.save()
            applyWindowAppearance(mode)
        }
    }

    func applyWindowAppearance(_ mode: AppThemeMode) {
        let appearance = NSAppearance(named: mode == .dark ? .darkAqua : .aqua)
        for window in NSApplication.shared.windows {
            window.appearance = appearance
        }
    }

    func openSettingsSheet() {
        settingsDraft = config
        settingsDraft.allowedProfiles = config.effectiveAllowedProfiles
        settingsMinScoreText = String(Int(config.minScore))
        settingsMaxLatencyText = String(config.maxLatencyMs)
        revealSubscriptionURL = false
        setupProbeMessage = nil
        setupProbeIsError = false
        clearManualSubscriptionInputs()
        if !isPreviewMode {
            refreshAvailableClashProfiles()
        }
        showManualSubscriptionForm = availableClashProfiles.isEmpty && settingsDraft.allowedProfiles.isEmpty
        showSettings = true
    }

    func refreshAvailableClashProfiles() {
        let fresh = ClashDetector.readAvailableProfiles(preferredClient: env.clientType)
        if !fresh.isEmpty {
            availableClashProfiles = fresh
        } else {
            availableClashProfiles = env.availableProfiles
        }
    }

    func probeCurrentExitInSettings() {
        guard !isPreviewMode, !isProbingExitForSetup else { return }
        isProbingExitForSetup = true
        setupProbeMessage = nil
        setupProbeIsError = false
        let draftCopy = settingsDraft

        DispatchQueue.global(qos: .userInitiated).async { [weak self] in
            let result = CheckEngine.probeCurrentExitForSetup(config: draftCopy)
            DispatchQueue.main.async {
                guard let self else { return }
                self.isProbingExitForSetup = false
                switch result {
                case .success(let info):
                    self.settingsDraft.expectedIP = info.ip
                    self.settingsDraft.expectedCountry = info.country
                    let nodeSuffix = info.node.map { " · \($0)" } ?? ""
                    self.setupProbeIsError = false
                    self.setupProbeMessage = "已读取代理出口：\(IPMasker.maskPublicIPs(info.ip)) · \(info.country) (\(info.colo))\(nodeSuffix)，点下方保存即可生效"
                case .failure(let err):
                    self.setupProbeIsError = true
                    self.setupProbeMessage = err.localizedDescription
                }
            }
        }
    }

    func clearManualSubscriptionInputs() {
        manualSubURL = ""
        manualSubHost = ""
        manualSubName = ""
        manualSubUID = ""
    }

    func isClashProfileSelected(_ profile: ClashProfileInfo) -> Bool {
        settingsDraft.allowedProfiles.contains { $0.matchesClashProfileSelection(profile) }
    }

    func toggleClashProfileSelection(_ profile: ClashProfileInfo) {
        if isClashProfileSelected(profile) {
            settingsDraft.allowedProfiles.removeAll { $0.matchesClashProfileSelection(profile) }
        } else {
            settingsDraft.allowedProfiles.append(AllowedSubscriptionProfile(from: profile))
        }
    }

    var manualAllowedProfiles: [AllowedSubscriptionProfile] {
        settingsDraft.allowedProfiles.filter { entry in
            !availableClashProfiles.contains { entry.matchesClashProfileSelection($0) }
        }
    }

    var canCommitManualSubscription: Bool {
        !manualSubURL.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty
            || !manualSubHost.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty
            || !manualSubName.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty
            || !manualSubUID.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty
    }

    func commitManualSubscription() {
        let url = manualSubURL.trimmingCharacters(in: .whitespacesAndNewlines)
        var host = manualSubHost.trimmingCharacters(in: .whitespacesAndNewlines)
        if host.isEmpty && !url.isEmpty, let parsedHost = URLComponents(string: url)?.host, !parsedHost.isEmpty {
            host = parsedHost
        }
        let name = manualSubName.trimmingCharacters(in: .whitespacesAndNewlines)
        let uid = manualSubUID.trimmingCharacters(in: .whitespacesAndNewlines)
        let entry = AllowedSubscriptionProfile(url: url, host: host, name: name, uid: uid)
        guard entry.isConfigured else { return }

        let normURL = CheckEngine.normalizeSubscriptionURL(entry.url)
        let alreadyExists = settingsDraft.allowedProfiles.contains { existing in
            if !normURL.isEmpty {
                return CheckEngine.normalizeSubscriptionURL(existing.url) == normURL
            }
            return existing.uid == entry.uid
                && existing.host.lowercased() == entry.host.lowercased()
                && existing.name == entry.name
        }
        if !alreadyExists {
            settingsDraft.allowedProfiles.append(entry)
        }
        clearManualSubscriptionInputs()
        showManualSubscriptionForm = false
    }

    func removeAllowedProfile(id: UUID) {
        settingsDraft.allowedProfiles.removeAll { $0.id == id }
    }

    func addCurrentSubscriptionFromClash() {
        if let current = availableClashProfiles.first(where: \.isCurrent) {
            if !isClashProfileSelected(current) {
                settingsDraft.allowedProfiles.append(AllowedSubscriptionProfile(from: current))
            }
            return
        }
        let entry = AllowedSubscriptionProfile(
            url: env.currentProfileURL ?? "",
            host: env.currentProfileHost ?? "",
            name: env.currentProfileName ?? "",
            uid: env.currentProfileUID ?? ""
        )
        guard entry.isConfigured else { return }
        settingsDraft.allowedProfiles.append(entry)
        settingsDraft.normalizeAndSyncAllowedProfiles()
    }

    var completedCount: Int {
        items.filter { $0.status == .passed || $0.status == .failed }.count
    }

    var passedCount: Int {
        items.filter { $0.status == .passed }.count
    }

    var failedCount: Int {
        items.filter { $0.status == .failed }.count
    }

    var progressFraction: Double {
        guard !items.isEmpty else { return 0 }
        return Double(passedCount) / Double(items.count)
    }

    var checkProgressFraction: Double {
        guard !items.isEmpty else { return 0 }
        return Double(completedCount) / Double(items.count)
    }

    var allPassed: Bool {
        !items.isEmpty && passedCount == items.count
    }

    var allItemsExpanded: Bool {
        !items.isEmpty && expandedItemIDs.count == items.count
    }

    func toggleExpandAll() {
        if allItemsExpanded {
            expandedItemIDs.removeAll()
        } else {
            expandedItemIDs = Set(items.map(\.id))
        }
    }

    var activeSessions: [ManagedSession] {
        if case .running(let sessions, _, _) = sessionState { return sessions }
        return []
    }

    var isRunningClaude: Bool {
        !activeSessions.isEmpty
    }

    var isDesktopAlreadyRunning: Bool {
        activeSessions.contains(where: { $0.target == .desktopApp })
    }

    var canSafeLaunch: Bool {
        LaunchGatePolicy.canSafeLaunch(isChecking: isChecking, items: items)
    }

    var launchButtonTitle: String {
        if config.launchTarget == .desktopApp && isDesktopAlreadyRunning {
            return "切到桌面端"
        }
        if config.launchTarget == .cliTerminal && isRunningClaude {
            return "再开一个终端"
        }
        return "安全打开"
    }

    var canSafeClose: Bool {
        isRunningClaude
    }

    var exitIPDisplay: String {
        if let val = items.first(where: { $0.id == 4 && $0.status == .passed })?.measuredValue, !val.isEmpty {
            let masked = IPMasker.maskPublicIPs(val)
            return masked.components(separatedBy: " · ").first ?? masked
        }
        return config.expectedIP.isEmpty ? "未配置" : IPMasker.maskPublicIPs(config.expectedIP)
    }

    var exitRegionDisplay: String {
        if let val = items.first(where: { $0.id == 4 && $0.status == .passed })?.measuredValue {
            let parts = val.components(separatedBy: " · ")
            if parts.count > 1 { return parts[1] }
        }
        return config.expectedCountry.isEmpty ? "--" : config.expectedCountry
    }

    var nodeDisplay: String {
        if let val = items.first(where: { $0.id == 8 && $0.status == .passed })?.measuredValue, !val.isEmpty {
            return val.components(separatedBy: " · ").first ?? val
        }
        return "待核验"
    }

    var latencyDisplay: String {
        if let val = items.first(where: { $0.id == 8 && $0.status == .passed })?.measuredValue {
            let parts = val.components(separatedBy: " · ")
            if parts.count > 1 { return parts[1] }
        }
        return "--"
    }

    /// Abbreviates user home prefix to `~` for crisp single-line display.
    var displayCLIWorkdir: String {
        let raw = config.cliWorkingDirectory
        let home = FileManager.default.homeDirectoryForCurrentUser.path
        if raw == home { return "~" }
        if raw.hasPrefix(home + "/") {
            return "~" + raw.dropFirst(home.count)
        }
        if raw.hasPrefix("/Users/") {
            let parts = raw.split(separator: "/", omittingEmptySubsequences: true)
            if parts.count >= 3 {
                return "~/" + parts.dropFirst(2).joined(separator: "/")
            }
        }
        return raw
    }

    func confirmManualScoreOverride(itemId: Int) {
        if LaunchGatePolicy.applyManualScoreOverride(items: &items, itemId: itemId) {
            GuardLogger.shared.warn("检查 #\(itemId) 用户在接口暂不可达时确认了单次人工放行")
        }
    }

    func startChecks() {
        guard !isPreviewMode else { return }
        guard !isChecking, !isRunningClaude else { return }
        isOriginalClaudeLocked = ClaudeAppLock.isLocked()
        isChecking = true
        lastErrorBanner = nil
        if case .stoppedWithAlert = sessionState {
            sessionState = .idle
        }
        items = CheckItem.initialChecklist(config: config)
        let currentConfig = config

        DispatchQueue.global(qos: .userInitiated).async { [weak self] in
            let _ = CheckEngine.runAllChecks(
                config: currentConfig,
                onEnvironmentDetected: { detected in
                    DispatchQueue.main.async {
                        self?.env = detected
                        if !detected.availableProfiles.isEmpty {
                            self?.availableClashProfiles = detected.availableProfiles
                        }
                    }
                },
                onItemUpdate: { updated in
                    DispatchQueue.main.async {
                        guard let self, let idx = self.items.firstIndex(where: { $0.id == updated.id }) else { return }
                        self.items[idx] = updated
                    }
                }
            )
            DispatchQueue.main.async {
                self?.isChecking = false
            }
        }
    }

    func safeLaunch() {
        guard !isPreviewMode else { return }
        guard canSafeLaunch else { return }
        lastErrorBanner = nil
        needsAppManagementPermission = false
        config.save()

        let result = processGuard.launch(target: config.launchTarget, config: config, env: env)
        isOriginalClaudeLocked = ClaudeAppLock.isLocked()
        switch result {
        case .success:
            break
        case .failure(let error):
            if let lockErr = error as? ClaudeAppLock.LockError, case .permissionDenied = lockErr {
                needsAppManagementPermission = true
            }
            lastErrorBanner = error.localizedDescription
        }
    }

    func closeSingleSession(_ id: UUID) {
        guard !isPreviewMode else { return }
        processGuard.closeSession(id: id)
    }

    func ensureLockedOnStartup() {
        guard !isPreviewMode else { return }
        processGuard.setUserExplicitlyUnlocked(false)
        if !ClaudeAppLock.isLocked() {
            switch ClaudeAppLock.setLocked(true) {
            case .success:
                break
            case .failure(let err):
                if case .permissionDenied = err {
                    needsAppManagementPermission = true
                }
                lastErrorBanner = err.localizedDescription
            }
        }
        isOriginalClaudeLocked = ClaudeAppLock.isLocked()
    }

    func toggleOriginalClaudeLock() {
        guard !isPreviewMode else { return }
        lastErrorBanner = nil
        needsAppManagementPermission = false
        let targetLock = !ClaudeAppLock.isLocked()
        processGuard.setUserExplicitlyUnlocked(!targetLock)
        switch ClaudeAppLock.setLocked(targetLock) {
        case .success:
            isOriginalClaudeLocked = ClaudeAppLock.isLocked()
        case .failure(let err):
            if case .permissionDenied = err {
                needsAppManagementPermission = true
            }
            lastErrorBanner = err.localizedDescription
            isOriginalClaudeLocked = ClaudeAppLock.isLocked()
        }
    }

    func safeShutdown() {
        guard !isPreviewMode else { return }
        guard isRunningClaude else { return }
        processGuard.safeShutdown()
        sessionState = .idle
    }

    func saveSettingsDraftAndRecheck() {
        if canCommitManualSubscription {
            commitManualSubscription()
        }
        var updated = settingsDraft
        if let parsedScore = Double(settingsMinScoreText.trimmingCharacters(in: .whitespaces)),
           parsedScore.isFinite, parsedScore >= 0, parsedScore <= 100 {
            updated.minScore = parsedScore
        }
        if let parsedLat = Int(settingsMaxLatencyText.trimmingCharacters(in: .whitespaces)),
           parsedLat >= 200, parsedLat <= 60000 {
            updated.maxLatencyMs = parsedLat
        }
        updated.normalizeAndSyncAllowedProfiles()
        saveConfigAndRecheck(updated)
    }

    func saveConfigAndRecheck(_ updated: GuardConfig) {
        self.config = updated
        showSettings = false
        guard !isPreviewMode else { return }
        updated.save()
        applyWindowAppearance(updated.themeMode)
        if !isRunningClaude {
            startChecks()
        }
    }

    func openLogFile() {
        guard !isPreviewMode else { return }
        let url = GuardLogger.shared.logURL
        if !FileManager.default.fileExists(atPath: url.path) {
            GuardLogger.shared.info("打开日志文件")
        }
        NSWorkspace.shared.open(url)
    }

    func chooseWorkingDirectory() {
        guard !isPreviewMode else { return }
        let panel = NSOpenPanel()
        panel.canChooseDirectories = true
        panel.canChooseFiles = false
        panel.allowsMultipleSelection = false
        panel.directoryURL = URL(fileURLWithPath: config.cliWorkingDirectory)
        if panel.runModal() == .OK, let selected = panel.url {
            config.cliWorkingDirectory = selected.path
            config.save()
        }
    }

    func toggleExpanded(_ id: Int) {
        if expandedItemIDs.contains(id) {
            expandedItemIDs.remove(id)
        } else {
            expandedItemIDs.insert(id)
        }
    }

    func setControlHovered(_ id: String, hovered: Bool) {
        if hovered {
            hoveredControlID = id
        } else if hoveredControlID == id {
            hoveredControlID = nil
        }
    }

    func cleanupBeforeQuit() {
        guard !isPreviewMode else { return }
        processGuard.stopBackgroundProtection()
        if isRunningClaude {
            processGuard.safeShutdown(sync: true)
        }
    }
}

// MARK: - Round 3 Champion Theme: Aura Bento Liquid Glass (Light Default & Obsidian Dark)

private struct GuardTheme {
    let isDark: Bool

    var stageCanvas: Color {
        isDark ? Color(red: 0.043, green: 0.056, blue: 0.080)   // #0B0E14
               : Color(red: 0.980, green: 0.986, blue: 0.994)   // #FAFBFD
    }

    var sidebarCanvas: Color {
        isDark ? Color(red: 0.062, green: 0.082, blue: 0.115)   // #10151D
               : Color(red: 0.935, green: 0.954, blue: 0.976)   // #EEF3F9
    }

    var cardSurface: Color {
        isDark ? Color(red: 0.086, green: 0.110, blue: 0.150)   // #161C26
               : Color.white
    }

    var unselectedCardSurface: Color {
        isDark ? Color.white.opacity(0.038)
               : Color.white.opacity(0.64)
    }

    var recessedTrack: Color {
        isDark ? Color.white.opacity(0.085)
               : Color(red: 0.895, green: 0.925, blue: 0.958)   // #E4ECF4 crisp recess
    }

    var cardSubtle: Color {
        isDark ? Color.white.opacity(0.055)
               : Color(red: 0.942, green: 0.960, blue: 0.982)
    }

    var cardElevated: Color {
        isDark ? Color(red: 0.125, green: 0.156, blue: 0.212)
               : Color.white
    }

    var cardBorder: Color {
        isDark ? Color.white.opacity(0.095)
               : Color(red: 0.780, green: 0.832, blue: 0.892).opacity(0.64)
    }

    var innerBevelTop: Color {
        isDark ? Color.white.opacity(0.14)
               : Color.white.opacity(0.96)
    }

    var divider: Color {
        isDark ? Color.white.opacity(0.08)
               : Color(red: 0.812, green: 0.855, blue: 0.908).opacity(0.60)
    }

    var rowHover: Color {
        isDark ? Color.white.opacity(0.042)
               : Color(red: 0.925, green: 0.953, blue: 0.985).opacity(0.68)
    }

    // WCAG AA+ High-Legibility Typography Tokens
    var primaryText: Color {
        isDark ? Color(red: 0.950, green: 0.968, blue: 0.992)
               : Color(red: 0.065, green: 0.095, blue: 0.145)
    }

    var secondaryText: Color {
        isDark ? Color(red: 0.675, green: 0.730, blue: 0.812)   // High legibility in Dark
               : Color(red: 0.340, green: 0.402, blue: 0.482)
    }

    var tertiaryText: Color {
        isDark ? Color(red: 0.520, green: 0.585, blue: 0.675)   // Crisp readable Dark captions
               : Color(red: 0.485, green: 0.545, blue: 0.625)
    }

    var chevronColor: Color {
        isDark ? Color(red: 0.560, green: 0.625, blue: 0.720)
               : Color(red: 0.520, green: 0.580, blue: 0.660)
    }

    var badgeBackground: Color {
        isDark ? Color.white.opacity(0.078)
               : Color(red: 0.930, green: 0.952, blue: 0.978)
    }

    var badgeText: Color {
        isDark ? Color(red: 0.835, green: 0.880, blue: 0.940)
               : Color(red: 0.210, green: 0.280, blue: 0.370)
    }

    // Twin-Wing Liquid Glass Logo Accents (Emerald Jade × Glacier Sapphire)
    var brandTeal: Color {
        isDark ? Color(red: 0.175, green: 0.855, blue: 0.705)
               : Color(red: 0.045, green: 0.575, blue: 0.495)
    }

    var brandGlacier: Color {
        isDark ? Color(red: 0.420, green: 0.680, blue: 1.000)
               : Color(red: 0.175, green: 0.435, blue: 0.905)
    }

    var emerald: Color {
        isDark ? Color(red: 0.200, green: 0.855, blue: 0.595)
               : Color(red: 0.055, green: 0.620, blue: 0.425)
    }

    var ctaStart: Color {
        isDark ? Color(red: 0.095, green: 0.735, blue: 0.565)
               : Color(red: 0.055, green: 0.635, blue: 0.505)
    }

    var ctaEnd: Color {
        isDark ? Color(red: 0.155, green: 0.515, blue: 0.900)
               : Color(red: 0.105, green: 0.475, blue: 0.805)
    }

    var amber: Color {
        isDark ? Color(red: 0.985, green: 0.740, blue: 0.290)
               : Color(red: 0.706, green: 0.325, blue: 0.035)   // Deep #B45309 for rich Light contrast
    }

    var crimson: Color {
        isDark ? Color(red: 0.985, green: 0.430, blue: 0.470)
               : Color(red: 0.825, green: 0.180, blue: 0.240)
    }

    var cardShadow: Color {
        isDark ? Color.black.opacity(0.42)
               : Color(red: 0.08, green: 0.16, blue: 0.28).opacity(0.068)
    }
}

// MARK: - Brand Icon Loader (100% Original Liquid Glass Aegis Shield, Never Official Claude Icon)

private enum GuardBrandIcon {
    static let appVersionLabel: String = {
        let ver = Bundle.main.infoDictionary?["CFBundleShortVersionString"] as? String
        let trimmed = ver?.trimmingCharacters(in: .whitespacesAndNewlines) ?? ""
        return trimmed.isEmpty ? "v0.0.1" : "v\(trimmed)"
    }()

    static let markImage: NSImage? = {
        let bundle = Bundle.main
        if let url = bundle.url(forResource: "AppIconMark", withExtension: "png"),
           let img = NSImage(contentsOf: url) {
            return img
        }
        if let url = bundle.url(forResource: "AppIcon", withExtension: "icns"),
           let img = NSImage(contentsOf: url) {
            return img
        }
        let cwdPath = URL(fileURLWithPath: FileManager.default.currentDirectoryPath)
            .appendingPathComponent("Resources/AppIconMark.png").path
        if FileManager.default.fileExists(atPath: cwdPath),
           let img = NSImage(contentsOfFile: cwdPath) {
            return img
        }
        return nil
    }()
}

// MARK: - Bespoke Controls

private struct TactileScaleStyle: ButtonStyle {
    var pressedScale: CGFloat = 0.972

    func makeBody(configuration: Configuration) -> some View {
        configuration.label
            .scaleEffect(configuration.isPressed ? pressedScale : 1.0)
            .brightness(configuration.isPressed ? -0.025 : 0)
            .animation(.spring(response: 0.18, dampingFraction: 0.78), value: configuration.isPressed)
    }
}

private struct KeycapBadge: View {
    let keys: String
    let foreground: Color
    let background: Color

    var body: some View {
        Text(keys)
            .font(.system(size: 10, weight: .semibold, design: .rounded))
            .foregroundColor(foreground)
            .padding(.horizontal, 5)
            .padding(.vertical, 1.5)
            .background(
                RoundedRectangle(cornerRadius: 4.5, style: .continuous)
                    .fill(background)
            )
    }
}

/// Custom liquid-glass toggle switch that always preserves crisp emerald tint regardless of window focus.
private struct AegisToggleSwitch: View {
    @Binding var isOn: Bool
    let theme: GuardTheme

    var body: some View {
        Button {
            withAnimation(.spring(response: 0.24, dampingFraction: 0.80)) {
                isOn.toggle()
            }
        } label: {
            ZStack(alignment: isOn ? .trailing : .leading) {
                Capsule()
                    .fill(
                        isOn
                            ? LinearGradient(colors: [theme.ctaStart, theme.brandTeal], startPoint: .leading, endPoint: .trailing)
                            : LinearGradient(colors: [theme.recessedTrack, theme.recessedTrack], startPoint: .leading, endPoint: .trailing)
                    )
                    .overlay(
                        Capsule()
                            .stroke(isOn ? Color.white.opacity(0.20) : theme.cardBorder, lineWidth: 0.75)
                    )
                    .frame(width: 36, height: 20)

                Circle()
                    .fill(Color.white)
                    .frame(width: 16, height: 16)
                    .shadow(color: Color.black.opacity(0.22), radius: 2, x: 0, y: 1)
                    .padding(2)
            }
        }
        .buttonStyle(.plain)
    }
}

// MARK: - Main ContentView (Round 3 Champion: Aura Bento Liquid Glass)

struct ContentView: View {
    @ObservedObject var vm: GuardViewModel
    @Namespace private var themeSwitchNS

    private var theme: GuardTheme {
        GuardTheme(isDark: vm.isDarkMode)
    }

    private static let timeFormatter: DateFormatter = {
        let f = DateFormatter()
        f.dateFormat = "HH:mm:ss"
        return f
    }()

    var body: some View {
        HStack(spacing: 0) {
            // LEFT CONTROL RAIL (296pt): Brand + Radar + Bento Telemetry + Targets + Dual Lock + Launch Dock
            leftControlRail
                .frame(width: 296)

            Rectangle()
                .fill(theme.divider)
                .frame(width: 0.85)

            // RIGHT CHECKLIST STAGE: Utility Bar + Session/Alert Banner + 01~09 Zero-Clipping Matrix
            rightChecklistStage
        }
        .frame(minWidth: 840, idealWidth: 912, minHeight: 604, idealHeight: 638)
        .background(theme.stageCanvas)
        .preferredColorScheme(vm.isDarkMode ? .dark : .light)
        .ignoresSafeArea(.container, edges: .top)
        .onAppear {
            if !vm.isPreviewMode {
                vm.applyWindowAppearance(vm.config.themeMode)
                vm.startChecks()
                vm.ensureLockedOnStartup()
            }
        }
        .sheet(isPresented: $vm.showSettings) {
            SettingsSheet(vm: vm)
                .preferredColorScheme(vm.settingsDraft.themeMode == .dark ? .dark : .light)
        }
    }

    // MARK: Left Control Rail

    private var leftControlRail: some View {
        ZStack {
            theme.sidebarCanvas

            // Twin-wing Prism ambient aurora
            RadialGradient(
                colors: [theme.brandTeal.opacity(theme.isDark ? 0.16 : 0.11), .clear],
                center: UnitPoint(x: 0.16, y: 0.16),
                startRadius: 5,
                endRadius: 240
            )
            RadialGradient(
                colors: [theme.brandGlacier.opacity(theme.isDark ? 0.14 : 0.085), .clear],
                center: UnitPoint(x: 0.86, y: 0.30),
                startRadius: 5,
                endRadius: 220
            )

            VStack(spacing: 12) {
                // Native traffic-light clearance
                Color.clear.frame(height: 22)

                // Brand Identity Header
                HStack(spacing: 12) {
                    if let img = GuardBrandIcon.markImage {
                        Image(nsImage: img)
                            .resizable()
                            .interpolation(.high)
                            .scaledToFit()
                            .frame(width: 48, height: 48)
                            .clipShape(RoundedRectangle(cornerRadius: 11, style: .continuous))
                            .overlay(
                                RoundedRectangle(cornerRadius: 11, style: .continuous)
                                    .stroke(
                                        theme.isDark ? Color.white.opacity(0.18) : Color.white.opacity(0.85),
                                        lineWidth: 0.85
                                    )
                            )
                            .shadow(
                                color: theme.isDark ? theme.brandTeal.opacity(0.34) : theme.brandTeal.opacity(0.20),
                                radius: theme.isDark ? 10 : 7,
                                x: 0,
                                y: 3
                            )
                    }
                    VStack(alignment: .leading, spacing: 3) {
                        Text("Claude 安全启动")
                            .font(.system(size: 16, weight: .bold, design: .rounded))
                            .foregroundColor(theme.primaryText)
                        HStack(spacing: 5) {
                            Text("AEGIS GATE")
                                .font(.system(size: 9.2, weight: .bold, design: .monospaced))
                                .tracking(1.1)
                                .foregroundColor(theme.brandTeal)
                            Circle()
                                .fill(theme.tertiaryText.opacity(0.6))
                                .frame(width: 3, height: 3)
                            Text(GuardBrandIcon.appVersionLabel)
                                .font(.system(size: 9.5, weight: .semibold, design: .monospaced))
                                .foregroundColor(theme.tertiaryText)
                        }
                    }
                    Spacer()
                }

                // Hero Circular Radar Card
                radarHeroCard

                // Asymmetric Telemetry Bento (56% Exit IP / 44% Node — Zero Truncation!)
                HStack(spacing: 8) {
                    telemetryTile(
                        icon: "globe.asia.australia.fill",
                        label: "出口地址",
                        primary: vm.exitIPDisplay,
                        secondary: vm.exitRegionDisplay,
                        accent: theme.brandTeal
                    )
                    .frame(width: 146)

                    telemetryTile(
                        icon: "bolt.shield.fill",
                        label: "落地节点",
                        primary: vm.nodeDisplay,
                        secondary: vm.latencyDisplay,
                        accent: theme.brandGlacier
                    )
                    .frame(maxWidth: .infinity)
                }

                // Target Mode Selector Cards
                targetModeCard

                Spacer(minLength: 2)

                // Interactive Dual-Lock Strip
                dualLockStrip

                // Launch CTA + Clearly Separated Secondary Safe Close
                VStack(spacing: 10) {
                    primaryLaunchButton

                    if vm.canSafeClose {
                        safeShutdownButton
                            .transition(.opacity.combined(with: .move(edge: .bottom)))
                    }
                }
            }
            .padding(.horizontal, 16)
            .padding(.bottom, 15)
        }
    }

    private var radarHeroCard: some View {
        let ringColor: Color = vm.isChecking ? theme.brandGlacier : (vm.allPassed ? theme.emerald : (vm.failedCount > 0 ? theme.crimson : theme.tertiaryText))
        let frac: Double = vm.isChecking ? max(0.08, vm.checkProgressFraction) : vm.progressFraction

        return VStack(spacing: 13) {
            HStack(spacing: 14) {
                ZStack {
                    Circle()
                        .fill(ringColor.opacity(theme.isDark ? 0.14 : 0.085))
                        .frame(width: 66, height: 66)

                    Circle()
                        .stroke(theme.recessedTrack.opacity(theme.isDark ? 0.85 : 0.7), lineWidth: 5.5)
                        .frame(width: 58, height: 58)

                    Circle()
                        .trim(from: 0, to: CGFloat(frac))
                        .stroke(
                            LinearGradient(
                                colors: [ringColor, vm.allPassed ? theme.brandGlacier : ringColor.opacity(0.75)],
                                startPoint: .topLeading,
                                endPoint: .bottomTrailing
                            ),
                            style: StrokeStyle(lineWidth: 5.5, lineCap: .round)
                        )
                        .rotationEffect(.degrees(-90))
                        .frame(width: 58, height: 58)
                        .shadow(color: ringColor.opacity(0.32), radius: 5, x: 0, y: 0)
                        .animation(.easeOut(duration: 0.35), value: frac)

                    VStack(spacing: -1.5) {
                        Text("\(vm.passedCount)")
                            .font(.system(size: 20, weight: .bold, design: .rounded))
                            .foregroundColor(ringColor)
                        Text("OF \(vm.items.count)")
                            .font(.system(size: 8, weight: .bold, design: .monospaced))
                            .foregroundColor(theme.secondaryText)
                    }
                }

                VStack(alignment: .leading, spacing: 4) {
                    HStack(spacing: 5) {
                        Circle()
                            .fill(ringColor)
                            .frame(width: 6, height: 6)
                        Text(radarStatusPill)
                            .font(.system(size: 11, weight: .bold))
                            .foregroundColor(ringColor)
                    }
                    .padding(.horizontal, 8)
                    .padding(.vertical, 2.8)
                    .background(Capsule().fill(ringColor.opacity(theme.isDark ? 0.17 : 0.11)))

                    Text(radarHeadline)
                        .font(.system(size: 14, weight: .bold, design: .rounded))
                        .foregroundColor(theme.primaryText)
                        .lineLimit(1)

                    Text(radarSubline)
                        .font(.system(size: 10.8))
                        .foregroundColor(theme.secondaryText)
                        .lineLimit(1)
                }
                Spacer(minLength: 0)
            }

            // 9-Segment Precision Bar (ample 13pt clearance from ring halo)
            HStack(spacing: 4) {
                ForEach(vm.items) { item in
                    Capsule()
                        .fill(segmentColor(for: item.status))
                        .frame(height: 4)
                        .animation(.easeOut(duration: 0.22), value: item.status)
                }
            }
        }
        .padding(.horizontal, 14)
        .padding(.vertical, 13)
        .background(
            RoundedRectangle(cornerRadius: 15, style: .continuous)
                .fill(theme.cardSurface)
        )
        .overlay(
            RoundedRectangle(cornerRadius: 15, style: .continuous)
                .strokeBorder(
                    LinearGradient(colors: [theme.innerBevelTop, theme.cardBorder], startPoint: .top, endPoint: .bottom),
                    lineWidth: 0.85
                )
        )
        .shadow(color: theme.cardShadow, radius: 10, x: 0, y: 3)
    }

    private var radarStatusPill: String {
        if vm.isChecking { return "正在检测" }
        if vm.isRunningClaude { return "门禁守护中" }
        if vm.allPassed { return "全绿就绪" }
        if vm.failedCount > 0 { return "\(vm.failedCount) 项已拦截" }
        return "待命"
    }

    private var radarHeadline: String {
        if vm.isChecking { return "核验代理与环境..." }
        if vm.isRunningClaude { return "\(vm.activeSessions.count) 个受管会话" }
        if vm.allPassed { return "通道纯净可启动" }
        if vm.failedCount > 0 { return "已拦截防直连" }
        return "准备就绪"
    }

    private var radarSubline: String {
        if vm.isRunningClaude { return "每 15s 同链路复查护航" }
        if vm.allPassed { return "零泄漏通过 · 随时启动" }
        if vm.failedCount > 0 { return "请先处理右侧标红项" }
        return "点击重检刷新状态"
    }

    private func segmentColor(for status: CheckStatus) -> Color {
        switch status {
        case .passed: return theme.emerald
        case .failed: return theme.crimson
        case .running: return theme.brandGlacier
        case .pending: return theme.recessedTrack
        }
    }

    private func telemetryTile(icon: String, label: String, primary: String, secondary: String, accent: Color) -> some View {
        VStack(alignment: .leading, spacing: 3.5) {
            HStack(spacing: 4.5) {
                Image(systemName: icon)
                    .font(.system(size: 10, weight: .semibold))
                    .foregroundColor(accent)
                Text(label)
                    .font(.system(size: 10, weight: .semibold))
                    .foregroundColor(theme.tertiaryText)
            }
            Text(primary)
                .font(.system(size: 11.2, weight: .bold, design: .monospaced))
                .foregroundColor(theme.primaryText)
                .lineLimit(1)
                .minimumScaleFactor(0.84)
            Text(secondary)
                .font(.system(size: 10.2, weight: .medium, design: .monospaced))
                .foregroundColor(accent)
                .lineLimit(1)
        }
        .padding(.horizontal, 10.5)
        .padding(.vertical, 9)
        .frame(maxWidth: .infinity, alignment: .leading)
        .background(
            RoundedRectangle(cornerRadius: 12, style: .continuous)
                .fill(theme.cardSurface)
        )
        .overlay(
            RoundedRectangle(cornerRadius: 12, style: .continuous)
                .stroke(theme.cardBorder, lineWidth: 0.78)
        )
    }

    private var targetModeCard: some View {
        VStack(alignment: .leading, spacing: 7) {
            Text("启动目标")
                .font(.system(size: 10.5, weight: .semibold))
                .foregroundColor(theme.tertiaryText)
                .padding(.leading, 2)

            VStack(spacing: 6) {
                ForEach(LaunchTarget.allCases) { target in
                    let selected = (vm.config.launchTarget == target)
                    Button {
                        withAnimation(.spring(response: 0.24, dampingFraction: 0.84)) {
                            vm.config.launchTarget = target
                            if !vm.isPreviewMode {
                                vm.config.save()
                            }
                        }
                    } label: {
                        HStack(spacing: 9.5) {
                            ZStack {
                                RoundedRectangle(cornerRadius: 7.5, style: .continuous)
                                    .fill(selected ? theme.brandTeal.opacity(theme.isDark ? 0.22 : 0.14) : theme.cardSubtle)
                                    .frame(width: 28, height: 28)
                                Image(systemName: target.systemImage)
                                    .font(.system(size: 12, weight: .semibold))
                                    .foregroundColor(selected ? theme.brandTeal : theme.secondaryText)
                            }
                            VStack(alignment: .leading, spacing: 1) {
                                Text(target.displayName)
                                    .font(.system(size: 12.2, weight: selected ? .bold : .medium))
                                    .foregroundColor(theme.primaryText)
                                Text(target == .desktopApp ? "官方桌面应用 · 独占门禁" : "支持多项目目录并发")
                                    .font(.system(size: 10))
                                    .foregroundColor(theme.secondaryText)
                            }
                            Spacer()
                            if selected {
                                Image(systemName: "checkmark.circle.fill")
                                    .font(.system(size: 13.5))
                                    .foregroundColor(theme.brandTeal)
                            }
                        }
                        .padding(.horizontal, 10)
                        .padding(.vertical, 7.5)
                        .background(
                            RoundedRectangle(cornerRadius: 11.5, style: .continuous)
                                .fill(selected ? theme.cardSurface : theme.unselectedCardSurface)
                        )
                        .overlay(
                            RoundedRectangle(cornerRadius: 11.5, style: .continuous)
                                .stroke(selected ? theme.brandTeal.opacity(0.48) : theme.cardBorder.opacity(0.65), lineWidth: selected ? 1.15 : 0.75)
                        )
                        .shadow(color: selected ? theme.cardShadow : .clear, radius: 5, x: 0, y: 2)
                    }
                    .buttonStyle(.plain)
                }
            }

            if vm.config.launchTarget == .cliTerminal {
                Button {
                    vm.chooseWorkingDirectory()
                } label: {
                    HStack(spacing: 6) {
                        Image(systemName: "folder.fill")
                            .font(.system(size: 10.5))
                            .foregroundColor(theme.brandGlacier)
                        Text(vm.displayCLIWorkdir)
                            .font(.system(size: 10.8, design: .monospaced))
                            .foregroundColor(theme.primaryText)
                            .lineLimit(1)
                            .truncationMode(.middle)
                        Spacer()
                        Text("更改")
                            .font(.system(size: 10.2, weight: .semibold))
                            .foregroundColor(theme.brandGlacier)
                    }
                    .padding(.horizontal, 10)
                    .padding(.vertical, 6.5)
                    .background(
                        RoundedRectangle(cornerRadius: 9.5, style: .continuous)
                            .fill(theme.cardSurface)
                    )
                    .overlay(
                        RoundedRectangle(cornerRadius: 9.5, style: .continuous)
                            .stroke(theme.brandGlacier.opacity(0.32), lineWidth: 0.8)
                    )
                }
                .buttonStyle(TactileScaleStyle())
                .help("当前路径：\(vm.config.cliWorkingDirectory)（点击更改）")
            }
        }
    }

    private var dualLockStrip: some View {
        let locked = vm.isOriginalClaudeLocked
        let tint = locked ? theme.emerald : theme.amber
        let isHov = vm.hoveredControlID == "lock"

        return Button {
            vm.toggleOriginalClaudeLock()
        } label: {
            HStack(spacing: 8.5) {
                Image(systemName: locked ? "lock.shield.fill" : "lock.open.fill")
                    .font(.system(size: 12.5, weight: .semibold))
                    .foregroundColor(tint)
                VStack(alignment: .leading, spacing: 0.5) {
                    Text(locked ? "双端已强制锁定" : "点击锁定双端入口")
                        .font(.system(size: 11.5, weight: .semibold))
                        .foregroundColor(tint)
                    Text(locked ? "桌面端与 CLI 均禁止直连" : "防止绕过安全门禁裸奔")
                        .font(.system(size: 9.8))
                        .foregroundColor(theme.secondaryText)
                }
                Spacer()
                HStack(spacing: 2.5) {
                    Text(locked ? "切换" : "锁定")
                        .font(.system(size: 9.8, weight: .semibold))
                        .foregroundColor(tint.opacity(isHov ? 1.0 : 0.72))
                    Image(systemName: locked ? "chevron.up.chevron.down" : "arrow.right")
                        .font(.system(size: 8.5, weight: .bold))
                        .foregroundColor(tint.opacity(isHov ? 1.0 : 0.72))
                }
            }
            .padding(.horizontal, 11)
            .padding(.vertical, 7.5)
            .background(
                RoundedRectangle(cornerRadius: 11, style: .continuous)
                    .fill(tint.opacity(isHov ? (theme.isDark ? 0.19 : 0.14) : (theme.isDark ? 0.12 : 0.08)))
            )
            .overlay(
                RoundedRectangle(cornerRadius: 11, style: .continuous)
                    .stroke(tint.opacity(isHov ? 0.48 : 0.28), lineWidth: 0.8)
            )
        }
        .buttonStyle(TactileScaleStyle())
        .onHover { h in
            withAnimation(.easeOut(duration: 0.14)) {
                vm.setControlHovered("lock", hovered: h)
            }
        }
        .help(locked ? "已禁止直接打开原版 Claude.app 与终端 claude（点击可临时解锁）" : "点击同时锁定原版 Claude.app 与终端 claude")
    }

    private var primaryLaunchButton: some View {
        let isHov = vm.hoveredControlID == "launch"
        return Button {
            vm.safeLaunch()
        } label: {
            HStack(spacing: 8) {
                Image(systemName: vm.canSafeLaunch ? "checkmark.shield.fill" : "shield.slash.fill")
                    .font(.system(size: 14, weight: .semibold))
                Text(vm.launchButtonTitle)
                    .font(.system(size: 13.5, weight: .bold))
                Spacer()
                KeycapBadge(
                    keys: "⌘↩",
                    foreground: vm.canSafeLaunch ? Color.white.opacity(0.92) : theme.tertiaryText,
                    background: vm.canSafeLaunch ? Color.white.opacity(0.20) : theme.cardSurface.opacity(0.55)
                )
            }
            .foregroundColor(vm.canSafeLaunch ? .white : theme.tertiaryText)
            .padding(.horizontal, 14)
            .frame(height: 42)
            .background(
                RoundedRectangle(cornerRadius: 12, style: .continuous)
                    .fill(
                        vm.canSafeLaunch
                            ? LinearGradient(colors: [theme.ctaStart, theme.ctaEnd], startPoint: .leading, endPoint: .trailing)
                            : LinearGradient(colors: [theme.recessedTrack, theme.recessedTrack], startPoint: .leading, endPoint: .trailing)
                    )
            )
            .overlay(
                RoundedRectangle(cornerRadius: 12, style: .continuous)
                    .strokeBorder(
                        vm.canSafeLaunch ? Color.white.opacity(0.30) : theme.cardBorder.opacity(0.65),
                        lineWidth: 0.85
                    )
            )
            .brightness(isHov ? 0.04 : 0)
            .shadow(
                color: vm.canSafeLaunch ? theme.brandTeal.opacity(isHov ? 0.44 : 0.28) : .clear,
                radius: isHov ? 12 : 8,
                x: 0,
                y: 4
            )
        }
        .buttonStyle(TactileScaleStyle())
        .keyboardShortcut(.return, modifiers: .command)
        .disabled(!vm.canSafeLaunch)
        .onHover { h in
            withAnimation(.easeOut(duration: 0.14)) {
                vm.setControlHovered("launch", hovered: h && vm.canSafeLaunch)
            }
        }
    }

    private var safeShutdownButton: some View {
        let isHov = vm.hoveredControlID == "shutdown"
        return Button {
            vm.safeShutdown()
        } label: {
            HStack(spacing: 6) {
                Image(systemName: "stop.circle.fill")
                    .font(.system(size: 11.5))
                Text(vm.activeSessions.count > 1 ? "全部安全关闭（\(vm.activeSessions.count)）" : "安全关闭")
                    .font(.system(size: 11.5, weight: .semibold))
            }
            .foregroundColor(theme.crimson)
            .frame(maxWidth: .infinity)
            .frame(height: 32)
            .background(
                RoundedRectangle(cornerRadius: 9.5, style: .continuous)
                    .fill(theme.crimson.opacity(isHov ? 0.16 : 0.08))
            )
            .overlay(
                RoundedRectangle(cornerRadius: 9.5, style: .continuous)
                    .stroke(theme.crimson.opacity(isHov ? 0.48 : 0.30), lineWidth: 0.8)
            )
        }
        .buttonStyle(TactileScaleStyle())
        .onHover { h in
            withAnimation(.easeOut(duration: 0.14)) {
                vm.setControlHovered("shutdown", hovered: h)
            }
        }
    }

    // MARK: Right Stage (Utility Bar + Status Banner + 01~09 Matrix)

    private var rightChecklistStage: some View {
        VStack(spacing: 0) {
            // Top Utility Bar
            HStack(spacing: 8) {
                VStack(alignment: .leading, spacing: 1.5) {
                    Text("九重安全门禁核验")
                        .font(.system(size: 14.5, weight: .bold, design: .rounded))
                        .foregroundColor(theme.primaryText)
                    Text("点击任意行展开核验明细 · 默认 Fail-Closed 拦截")
                        .font(.system(size: 10.8))
                        .foregroundColor(theme.secondaryText)
                }

                Spacer()

                // High-contrast Segmented Sun/Moon Theme Switcher
                compactThemeToggle

                // Recheck Pill (⌘R)
                let recheckDisabled = vm.isChecking || vm.isRunningClaude
                Button {
                    vm.startChecks()
                } label: {
                    HStack(spacing: 5) {
                        Image(systemName: "arrow.clockwise")
                            .font(.system(size: 11, weight: .semibold))
                        Text("重检")
                            .font(.system(size: 11.5, weight: .semibold))
                        KeycapBadge(
                            keys: "⌘R",
                            foreground: recheckDisabled ? theme.tertiaryText : theme.secondaryText,
                            background: theme.recessedTrack
                        )
                    }
                    .foregroundColor(recheckDisabled ? theme.tertiaryText : theme.primaryText)
                    .padding(.horizontal, 10)
                    .padding(.vertical, 5.5)
                    .background(Capsule().fill(theme.cardSurface))
                    .overlay(Capsule().stroke(theme.cardBorder, lineWidth: 0.8))
                }
                .buttonStyle(TactileScaleStyle())
                .keyboardShortcut("r", modifiers: .command)
                .disabled(recheckDisabled)
                .opacity(recheckDisabled ? 0.48 : 1)

                iconCircleButton(icon: "doc.text", id: "log", help: "查看运行与守护日志") {
                    vm.openLogFile()
                }

                iconCircleButton(icon: "slider.horizontal.3", id: "settings", help: "安全检测与外观设置 (⌘,)") {
                    vm.openSettingsSheet()
                }
                .keyboardShortcut(",", modifiers: .command)
            }
            .padding(.horizontal, 18)
            .padding(.top, 13)
            .padding(.bottom, 10)

            Rectangle()
                .fill(theme.divider)
                .frame(height: 0.75)

            // Dynamic Guard Session / Alert Banner
            if hasStatusBanner {
                statusBanner
                    .padding(.horizontal, 16)
                    .padding(.top, 10)
            }

            // 01~09 Precision Checklist Card
            ScrollView(.vertical, showsIndicators: true) {
                VStack(spacing: 0) {
                    ForEach(Array(vm.items.enumerated()), id: \.element.id) { idx, item in
                        CheckRowView(
                            item: item,
                            theme: theme,
                            isHovered: vm.hoveredItemID == item.id,
                            isExpanded: vm.expandedItemIDs.contains(item.id),
                            onHoverChange: { hovering in
                                withAnimation(.easeOut(duration: 0.12)) {
                                    if hovering {
                                        vm.hoveredItemID = item.id
                                    } else if vm.hoveredItemID == item.id {
                                        vm.hoveredItemID = nil
                                    }
                                }
                            },
                            onToggleExpand: {
                                withAnimation(.spring(response: 0.24, dampingFraction: 0.86)) {
                                    vm.toggleExpanded(item.id)
                                }
                            },
                            onManualConfirm: {
                                vm.confirmManualScoreOverride(itemId: item.id)
                            }
                        )
                        if idx < vm.items.count - 1 {
                            Rectangle()
                                .fill(theme.divider)
                                .frame(height: 0.75)
                                .padding(.leading, 50)
                                .padding(.trailing, 14)
                        }
                    }
                }
                .background(
                    RoundedRectangle(cornerRadius: 14, style: .continuous)
                        .fill(theme.cardSurface)
                )
                .clipShape(RoundedRectangle(cornerRadius: 14, style: .continuous))
                .overlay(
                    RoundedRectangle(cornerRadius: 14, style: .continuous)
                        .stroke(theme.cardBorder, lineWidth: 0.8)
                )
                .shadow(color: theme.cardShadow, radius: 10, x: 0, y: 3)
                .padding(.horizontal, 16)
                .padding(.vertical, 11)
            }

            Rectangle()
                .fill(theme.divider)
                .frame(height: 0.75)

            // Subtle Footer Strip
            HStack(spacing: 10) {
                HStack(spacing: 5.5) {
                    Circle()
                        .fill(vm.isRunningClaude ? theme.emerald : theme.brandTeal.opacity(0.8))
                        .frame(width: 6, height: 6)
                    Text(vm.isRunningClaude ? "门禁 127.0.0.1:17897 激活中" : "本地门禁端口 127.0.0.1:17897 就绪")
                        .font(.system(size: 10.8, design: .monospaced))
                        .foregroundColor(theme.secondaryText)
                }

                Spacer()

                Button {
                    withAnimation(.spring(response: 0.25, dampingFraction: 0.85)) {
                        vm.toggleExpandAll()
                    }
                } label: {
                    HStack(spacing: 4) {
                        Image(systemName: vm.allItemsExpanded ? "rectangle.compress.vertical" : "rectangle.expand.vertical")
                            .font(.system(size: 9.5, weight: .semibold))
                        Text(vm.allItemsExpanded ? "收起全部详情" : "展开全部详情")
                            .font(.system(size: 10.8, weight: .medium))
                    }
                    .foregroundColor(theme.secondaryText)
                }
                .buttonStyle(.plain)
            }
            .padding(.horizontal, 18)
            .padding(.vertical, 8.5)
            .background(theme.cardSurface.opacity(theme.isDark ? 0.55 : 0.72))
        }
    }

    private var compactThemeToggle: some View {
        HStack(spacing: 2) {
            ForEach(AppThemeMode.allCases) { mode in
                let active = (vm.config.themeMode == mode)
                Button {
                    withAnimation(.spring(response: 0.24, dampingFraction: 0.84)) {
                        vm.setThemeMode(mode)
                    }
                } label: {
                    Image(systemName: mode.systemImage)
                        .font(.system(size: 11, weight: .semibold))
                        .foregroundColor(active ? (mode == .light ? Color(red: 0.85, green: 0.48, blue: 0.04) : theme.brandGlacier) : theme.tertiaryText)
                        .frame(width: 26, height: 22)
                        .background {
                            if active {
                                Capsule()
                                    .fill(theme.cardElevated)
                                    .overlay(
                                        Capsule()
                                            .stroke(theme.isDark ? Color.white.opacity(0.14) : Color.black.opacity(0.06), lineWidth: 0.7)
                                    )
                                    .shadow(color: theme.cardShadow, radius: 3, x: 0, y: 1)
                                    .matchedGeometryEffect(id: "r3Theme", in: themeSwitchNS)
                            }
                        }
                }
                .buttonStyle(.plain)
                .help(mode == .light ? "切换到明亮模式" : "切换到黑夜模式")
            }
        }
        .padding(2.5)
        .background(Capsule().fill(theme.recessedTrack))
        .overlay(Capsule().stroke(theme.cardBorder.opacity(0.65), lineWidth: 0.7))
    }

    private func iconCircleButton(icon: String, id: String, help: String, action: @escaping () -> Void) -> some View {
        let hovered = (vm.hoveredControlID == id)
        return Button(action: action) {
            Image(systemName: icon)
                .font(.system(size: 11.5, weight: .semibold))
                .foregroundColor(hovered ? theme.primaryText : theme.secondaryText)
                .frame(width: 28, height: 27)
                .background(Circle().fill(hovered ? theme.cardElevated : theme.cardSurface))
                .overlay(Circle().stroke(theme.cardBorder, lineWidth: 0.8))
        }
        .buttonStyle(TactileScaleStyle())
        .onHover { h in
            withAnimation(.easeOut(duration: 0.14)) {
                vm.setControlHovered(id, hovered: h)
            }
        }
        .help(help)
    }

    private var hasStatusBanner: Bool {
        switch vm.sessionState {
        case .running, .stoppedWithAlert: return true
        case .idle: return vm.lastErrorBanner != nil
        }
    }

    @ViewBuilder
    private var statusBanner: some View {
        switch vm.sessionState {
        case .running(let sessions, let lastCheckAt, let lastIP):
            VStack(alignment: .leading, spacing: 6.5) {
                HStack(spacing: 8) {
                    Circle().fill(theme.emerald).frame(width: 7.5, height: 7.5)
                    Text("共享门禁守护中 · \(sessions.count) 个受管会话")
                        .font(.system(size: 12, weight: .semibold))
                        .foregroundColor(theme.primaryText)
                    Spacer()
                    let checkStr = lastCheckAt.map { Self.timeFormatter.string(from: $0) } ?? "--"
                    let displayIP = IPMasker.maskPublicIPs(lastIP ?? vm.config.expectedIP)
                    Text("复查 \(checkStr) · \(displayIP)")
                        .font(.system(size: 10.5, design: .monospaced))
                        .foregroundColor(theme.emerald)
                }

                ScrollView(.horizontal, showsIndicators: false) {
                    HStack(spacing: 6) {
                        ForEach(sessions) { s in
                            let folder = s.workdir.map { URL(fileURLWithPath: $0).lastPathComponent } ?? ""
                            let tag = s.target == .desktopApp ? "桌面端" : (folder.isEmpty ? "终端" : folder)
                            HStack(spacing: 5) {
                                Image(systemName: s.target.systemImage)
                                    .font(.system(size: 9.5, weight: .semibold))
                                    .foregroundColor(theme.emerald)
                                Text("\(tag) · \(String(s.pid))")
                                    .font(.system(size: 10.5, weight: .medium, design: .monospaced))
                                    .foregroundColor(theme.primaryText)
                                Button {
                                    vm.closeSingleSession(s.id)
                                } label: {
                                    Image(systemName: "xmark.circle.fill")
                                        .font(.system(size: 11))
                                        .foregroundColor(theme.tertiaryText)
                                }
                                .buttonStyle(.plain)
                                .help("单独关闭此会话 (PID \(String(s.pid)))")
                            }
                            .padding(.horizontal, 8.5)
                            .padding(.vertical, 3.5)
                            .background(Capsule().fill(theme.cardElevated))
                            .overlay(Capsule().stroke(theme.emerald.opacity(0.32), lineWidth: 0.75))
                        }
                    }
                    .padding(.trailing, 8)
                }
                .mask(
                    HStack(spacing: 0) {
                        Rectangle().fill(Color.black)
                        if sessions.count > 3 {
                            LinearGradient(colors: [Color.black, Color.clear], startPoint: .leading, endPoint: .trailing)
                                .frame(width: 24)
                        }
                    }
                )
            }
            .padding(.horizontal, 12)
            .padding(.vertical, 8.5)
            .background(RoundedRectangle(cornerRadius: 12, style: .continuous).fill(theme.emerald.opacity(theme.isDark ? 0.12 : 0.08)))
            .overlay(RoundedRectangle(cornerRadius: 12, style: .continuous).stroke(theme.emerald.opacity(0.30), lineWidth: 0.8))

        case .stoppedWithAlert(let reason, let at):
            HStack(spacing: 9) {
                Image(systemName: "exclamationmark.shield.fill")
                    .foregroundColor(theme.crimson)
                    .font(.system(size: 15))
                VStack(alignment: .leading, spacing: 1.5) {
                    Text("守护异常警报（\(Self.timeFormatter.string(from: at))）— 已自动终止 Claude")
                        .font(.system(size: 12, weight: .semibold))
                        .foregroundColor(theme.crimson)
                    Text(IPMasker.maskPublicIPs(reason))
                        .font(.system(size: 11))
                        .foregroundColor(theme.primaryText)
                }
                Spacer()
            }
            .padding(.horizontal, 12)
            .padding(.vertical, 9)
            .background(RoundedRectangle(cornerRadius: 12, style: .continuous).fill(theme.crimson.opacity(theme.isDark ? 0.14 : 0.08)))
            .overlay(RoundedRectangle(cornerRadius: 12, style: .continuous).stroke(theme.crimson.opacity(0.35), lineWidth: 0.8))

        case .idle:
            if let err = vm.lastErrorBanner {
                HStack(spacing: 8) {
                    Image(systemName: "xmark.octagon.fill")
                        .foregroundColor(theme.crimson)
                        .font(.system(size: 13.5))
                    Text(IPMasker.maskPublicIPs(err))
                        .font(.system(size: 11.5, weight: .medium))
                        .foregroundColor(theme.crimson)
                        .fixedSize(horizontal: false, vertical: true)
                    Spacer()
                    if vm.needsAppManagementPermission {
                        Button("前往开启权限") {
                            ClaudeAppLock.openAppManagementSettings()
                        }
                        .buttonStyle(.borderedProminent)
                        .tint(theme.crimson)
                        .controlSize(.small)
                    }
                }
                .padding(.horizontal, 12)
                .padding(.vertical, 8.5)
                .background(RoundedRectangle(cornerRadius: 12, style: .continuous).fill(theme.crimson.opacity(theme.isDark ? 0.13 : 0.075)))
                .overlay(RoundedRectangle(cornerRadius: 12, style: .continuous).stroke(theme.crimson.opacity(0.30), lineWidth: 0.8))
            } else if !vm.config.isSetupComplete {
                HStack(spacing: 10) {
                    ZStack {
                        RoundedRectangle(cornerRadius: 8, style: .continuous)
                            .fill(theme.brandTeal.opacity(theme.isDark ? 0.20 : 0.12))
                            .frame(width: 28, height: 28)
                        Image(systemName: "wand.and.stars")
                            .font(.system(size: 12.5, weight: .semibold))
                            .foregroundColor(theme.brandTeal)
                    }
                    VStack(alignment: .leading, spacing: 1.5) {
                        Text("首次使用？2 步完成安全门禁配置")
                            .font(.system(size: 11.8, weight: .bold))
                            .foregroundColor(theme.primaryText)
                        Text("在设置中一键读取当前 Clash 代理出口 IP，并勾选允许的订阅白名单即可就绪")
                            .font(.system(size: 10.6))
                            .foregroundColor(theme.secondaryText)
                            .lineLimit(1)
                    }
                    Spacer(minLength: 6)
                    Button {
                        vm.openSettingsSheet()
                    } label: {
                        HStack(spacing: 4) {
                            Text("立即配置")
                                .font(.system(size: 11, weight: .semibold))
                            Image(systemName: "arrow.right")
                                .font(.system(size: 9.5, weight: .bold))
                        }
                        .foregroundColor(.white)
                        .padding(.horizontal, 11)
                        .padding(.vertical, 5.5)
                        .background(
                            Capsule().fill(
                                LinearGradient(
                                    colors: [theme.ctaStart, theme.ctaEnd],
                                    startPoint: .leading,
                                    endPoint: .trailing
                                )
                            )
                        )
                    }
                    .buttonStyle(TactileScaleStyle())
                }
                .padding(.horizontal, 12)
                .padding(.vertical, 8.5)
                .background(
                    RoundedRectangle(cornerRadius: 12, style: .continuous)
                        .fill(theme.brandTeal.opacity(theme.isDark ? 0.12 : 0.07))
                )
                .overlay(
                    RoundedRectangle(cornerRadius: 12, style: .continuous)
                        .stroke(theme.brandTeal.opacity(0.32), lineWidth: 0.85)
                )
            }
        }
    }
}

// MARK: - Precision Checklist Row

private struct CheckRowView: View {
    let item: CheckItem
    let theme: GuardTheme
    let isHovered: Bool
    let isExpanded: Bool
    let onHoverChange: (Bool) -> Void
    let onToggleExpand: () -> Void
    let onManualConfirm: () -> Void

    private var cleanMeasuredValue: String {
        let masked = IPMasker.maskPublicIPs(item.measuredValue)
        let parts = masked.components(separatedBy: " · ")
        var deduped: [String] = []
        for part in parts where deduped.last != part {
            deduped.append(part)
        }
        return deduped.joined(separator: " · ")
    }

    private var hasInlineActions: Bool {
        item.status == .failed && (item.manualURL != nil || item.allowsManualConfirm || (item.actionLabel != nil && item.actionAppPath != nil))
    }

    private var showFullDetail: Bool {
        isExpanded || item.status == .failed
    }

    /// Only rotate chevron downward when user explicitly expanded or inline recovery controls are open.
    private var chevronPointsDown: Bool {
        isExpanded || hasInlineActions
    }

    /// Formats title cleanly with monospaced masked IP so dots never crush into bold asterisks.
    private var formattedTitle: Text {
        let masked = IPMasker.maskPublicIPs(item.title)
        if let range = masked.range(of: "***.") {
            let prefix = String(masked[..<range.lowerBound])
            let ipPart = String(masked[range.lowerBound...])
            let styledIP = Text(ipPart)
                .font(.system(size: 12.0, weight: .semibold, design: .monospaced))
            return Text("\(prefix)\(styledIP)")
                .font(.system(size: 12.3, weight: .semibold))
        }
        return Text(masked)
            .font(.system(size: 12.3, weight: .semibold))
    }

    var body: some View {
        HStack(alignment: .top, spacing: 9) {
            HStack(spacing: 7) {
                Text(String(format: "%02d", item.id))
                    .font(.system(size: 10.2, weight: .semibold, design: .monospaced))
                    .foregroundColor(item.status == .failed ? theme.crimson : theme.tertiaryText)
                    .frame(width: 15, alignment: .trailing)

                statusBadge
                    .frame(width: 18.5, height: 18.5)
            }
            .padding(.top, 1.5)

            VStack(alignment: .leading, spacing: showFullDetail ? 4 : 2.5) {
                HStack(alignment: .center, spacing: 8) {
                    formattedTitle
                        .foregroundColor(theme.primaryText)
                        .lineLimit(showFullDetail ? nil : 1)
                        .layoutPriority(1)

                    Spacer(minLength: 6)

                    if !cleanMeasuredValue.isEmpty {
                        Text(cleanMeasuredValue)
                            .font(.system(size: 10.4, weight: .medium, design: .monospaced))
                            .foregroundColor(item.status == .failed ? theme.crimson : theme.badgeText)
                            .lineLimit(showFullDetail ? nil : 1)
                            .truncationMode(.tail)
                            .padding(.horizontal, 8)
                            .padding(.vertical, 2.4)
                            .background(
                                RoundedRectangle(cornerRadius: 5.5, style: .continuous)
                                    .fill(
                                        item.status == .failed
                                            ? theme.crimson.opacity(theme.isDark ? 0.17 : 0.11)
                                            : theme.badgeBackground
                                    )
                            )
                            .frame(maxWidth: showFullDetail ? .infinity : 310, alignment: .trailing)
                            .help(cleanMeasuredValue)
                    }

                    Image(systemName: "chevron.right")
                        .font(.system(size: 8.8, weight: .semibold))
                        .foregroundColor(theme.chevronColor.opacity(isHovered || chevronPointsDown ? 0.95 : 0.65))
                        .rotationEffect(.degrees(chevronPointsDown ? 90 : 0))
                        .animation(.easeOut(duration: 0.16), value: chevronPointsDown)
                }

                Text(IPMasker.maskPublicIPs(item.detail))
                    .font(.system(size: 10.9))
                    .foregroundColor(item.status == .failed ? theme.crimson.opacity(0.95) : theme.secondaryText)
                    .lineLimit(showFullDetail ? nil : 1)
                    .truncationMode(.tail)
                    .fixedSize(horizontal: false, vertical: showFullDetail)

                if hasInlineActions {
                    HStack(spacing: 8) {
                        if let url = item.manualURL {
                            compactActionPill(title: "打开网页核验", icon: "safari", tint: theme.brandGlacier) {
                                NSWorkspace.shared.open(url)
                            }
                        }
                        if item.allowsManualConfirm {
                            compactActionPill(title: "我已核验，本次放行", icon: "checkmark.circle", tint: theme.amber) {
                                onManualConfirm()
                            }
                        }
                        if let label = item.actionLabel, let appPath = item.actionAppPath {
                            compactActionPill(title: label, icon: "arrow.up.forward.app", tint: theme.brandTeal) {
                                NSWorkspace.shared.open(URL(fileURLWithPath: appPath))
                            }
                        }
                    }
                    .padding(.top, 3)
                }
            }
        }
        .padding(.horizontal, 13.5)
        .padding(.vertical, 8.2)
        .background(rowBackground)
        .contentShape(Rectangle())
        .onTapGesture { onToggleExpand() }
        .onHover { onHoverChange($0) }
    }

    private var rowBackground: Color {
        if item.status == .failed {
            return theme.crimson.opacity(isHovered ? (theme.isDark ? 0.14 : 0.085) : (theme.isDark ? 0.095 : 0.048))
        }
        return isHovered ? theme.rowHover : Color.clear
    }

    @ViewBuilder
    private var statusBadge: some View {
        switch item.status {
        case .pending:
            Circle()
                .stroke(theme.tertiaryText.opacity(0.55), lineWidth: 1.4)
                .frame(width: 14, height: 14)
        case .running:
            ProgressView().controlSize(.mini)
        case .passed:
            ZStack {
                Circle()
                    .fill(theme.emerald.opacity(theme.isDark ? 0.19 : 0.13))
                    .frame(width: 18.5, height: 18.5)
                Image(systemName: "checkmark")
                    .font(.system(size: 8.8, weight: .bold))
                    .foregroundColor(theme.emerald)
            }
        case .failed:
            ZStack {
                Circle()
                    .fill(theme.crimson.opacity(theme.isDark ? 0.22 : 0.15))
                    .frame(width: 18.5, height: 18.5)
                Image(systemName: "xmark")
                    .font(.system(size: 8.8, weight: .bold))
                    .foregroundColor(theme.crimson)
            }
        }
    }

    private func compactActionPill(title: String, icon: String, tint: Color, action: @escaping () -> Void) -> some View {
        Button(action: action) {
            HStack(spacing: 4.5) {
                Image(systemName: icon)
                    .font(.system(size: 9.8, weight: .semibold))
                Text(title)
                    .font(.system(size: 11, weight: .semibold))
            }
            .foregroundColor(tint)
            .padding(.horizontal, 9)
            .padding(.vertical, 4)
            .background(Capsule().fill(tint.opacity(theme.isDark ? 0.18 : 0.11)))
            .overlay(Capsule().stroke(tint.opacity(0.35), lineWidth: 0.75))
        }
        .buttonStyle(TactileScaleStyle())
    }
}

// MARK: - Pinned 3-Zone Modern Settings Sheet (Zero Clipping, Configurable Subscription URL, Liquid Switches)

struct SettingsSheet: View {
    @ObservedObject var vm: GuardViewModel
    @Namespace private var termPickerNS

    private var theme: GuardTheme {
        GuardTheme(isDark: vm.settingsDraft.themeMode == .dark)
    }

    var body: some View {
        VStack(alignment: .leading, spacing: 0) {
            // 1. Pinned Header
            HStack(spacing: 11) {
                ZStack {
                    RoundedRectangle(cornerRadius: 10, style: .continuous)
                        .fill(
                            LinearGradient(
                                colors: [theme.brandTeal.opacity(0.20), theme.brandGlacier.opacity(0.16)],
                                startPoint: .topLeading,
                                endPoint: .bottomTrailing
                            )
                        )
                        .frame(width: 34, height: 34)
                    Image(systemName: "slider.horizontal.3")
                        .font(.system(size: 14, weight: .semibold))
                        .foregroundColor(theme.brandTeal)
                }
                VStack(alignment: .leading, spacing: 2) {
                    Text("安全检测与外观设置")
                        .font(.system(size: 15, weight: .bold, design: .rounded))
                        .foregroundColor(theme.primaryText)
                    Text("配置以 0600 权限仅存本机，订阅地址在界面与日志中自动脱敏。")
                        .font(.system(size: 11))
                        .foregroundColor(theme.secondaryText)
                }
                Spacer()
            }
            .padding(.horizontal, 20)
            .padding(.vertical, 14)
            .background(theme.cardSurface)

            Rectangle().fill(theme.divider).frame(height: 0.75)

            // 2. Scrollable Middle Body (Fits comfortably with zero clipping)
            ScrollView(.vertical, showsIndicators: true) {
                VStack(spacing: 9.5) {
                    // Card 1: Theme Appearance
                    settingsCard(title: "界面主题", icon: "sparkles") {
                        HStack(spacing: 10) {
                            ForEach(AppThemeMode.allCases) { mode in
                                let selected = (vm.settingsDraft.themeMode == mode)
                                Button {
                                    withAnimation(.easeInOut(duration: 0.2)) {
                                        vm.settingsDraft.themeMode = mode
                                    }
                                } label: {
                                    HStack(spacing: 9) {
                                        ZStack {
                                            RoundedRectangle(cornerRadius: 7, style: .continuous)
                                                .fill(mode == .light
                                                      ? Color(red: 0.95, green: 0.97, blue: 0.99)
                                                      : Color(red: 0.08, green: 0.10, blue: 0.14))
                                                .frame(width: 28, height: 21)
                                                .overlay(
                                                    RoundedRectangle(cornerRadius: 7, style: .continuous)
                                                        .stroke(mode == .light ? Color.black.opacity(0.10) : Color.white.opacity(0.18), lineWidth: 0.7)
                                                )
                                            Image(systemName: mode.systemImage)
                                                .font(.system(size: 10, weight: .semibold))
                                                .foregroundColor(mode == .light ? Color(red: 0.85, green: 0.50, blue: 0.06) : Color(red: 0.44, green: 0.70, blue: 1.0))
                                        }
                                        VStack(alignment: .leading, spacing: 1) {
                                            Text(mode == .light ? "明亮模式（默认）" : "黑夜模式")
                                                .font(.system(size: 11.8, weight: .semibold))
                                                .foregroundColor(theme.primaryText)
                                            Text(mode == .light ? "珠光瓷白 · 日间高清晰" : "深曜石玻璃 · 夜间护眼")
                                                .font(.system(size: 9.8))
                                                .foregroundColor(theme.secondaryText)
                                        }
                                        Spacer()
                                        if selected {
                                            Image(systemName: "checkmark.circle.fill")
                                                .foregroundColor(theme.brandTeal)
                                                .font(.system(size: 14))
                                        }
                                    }
                                    .padding(.horizontal, 10)
                                    .padding(.vertical, 7.5)
                                    .background(
                                        RoundedRectangle(cornerRadius: 10, style: .continuous)
                                            .fill(selected ? theme.brandTeal.opacity(theme.isDark ? 0.15 : 0.085) : theme.cardSubtle)
                                    )
                                    .overlay(
                                        RoundedRectangle(cornerRadius: 10, style: .continuous)
                                            .stroke(selected ? theme.brandTeal.opacity(0.55) : theme.cardBorder.opacity(0.6), lineWidth: selected ? 1.15 : 0.7)
                                    )
                                }
                                .buttonStyle(.plain)
                            }
                        }
                    }

                    // Card 2: Exit IP & Reputation
                    settingsCard(
                        title: "出口与声誉校验",
                        icon: "network.badge.shield.half.filled",
                        trailingActionTitle: vm.isProbingExitForSetup ? "探测中..." : "读取当前代理出口",
                        trailingActionIcon: vm.isProbingExitForSetup ? "hourglass" : "wand.and.stars",
                        trailingAction: {
                            vm.probeCurrentExitInSettings()
                        }
                    ) {
                        VStack(alignment: .leading, spacing: 8) {
                            HStack(spacing: 10) {
                                settingsField("期望出口 IPv4", placeholder: "例如 198.51.100.10（可点右上角自动读取）", text: $vm.settingsDraft.expectedIP)
                                settingsField("期望国家代码", placeholder: "JP", text: $vm.settingsDraft.expectedCountry)
                                    .frame(width: 112)
                            }
                            if let msg = vm.setupProbeMessage {
                                HStack(spacing: 5.5) {
                                    Image(systemName: vm.setupProbeIsError ? "exclamationmark.triangle.fill" : "checkmark.circle.fill")
                                        .font(.system(size: 10.5))
                                        .foregroundColor(vm.setupProbeIsError ? theme.amber : theme.emerald)
                                    Text(IPMasker.maskPublicIPs(msg))
                                        .font(.system(size: 10.5, weight: .medium))
                                        .foregroundColor(vm.setupProbeIsError ? theme.amber : theme.emerald)
                                        .fixedSize(horizontal: false, vertical: true)
                                }
                                .padding(.horizontal, 9)
                                .padding(.vertical, 5.5)
                                .frame(maxWidth: .infinity, alignment: .leading)
                                .background(
                                    RoundedRectangle(cornerRadius: 8, style: .continuous)
                                        .fill((vm.setupProbeIsError ? theme.amber : theme.emerald).opacity(theme.isDark ? 0.14 : 0.085))
                                )
                            }
                            HStack(spacing: 10) {
                                settingsField("最低信任分 (0–100)", placeholder: "85", text: $vm.settingsMinScoreText)
                                settingsField("最大允许延迟 (ms)", placeholder: "6000", text: $vm.settingsMaxLatencyText)
                            }
                        }
                    }

                    // Card 3: Multi-Select Subscription Whitelist & Proxy Policy
                    settingsCard(
                        title: "订阅白名单（支持多选）与代理策略",
                        icon: "lock.shield",
                        trailingActionTitle: "刷新列表",
                        trailingActionIcon: "arrow.clockwise",
                        trailingAction: {
                            withAnimation(.easeInOut(duration: 0.18)) {
                                vm.refreshAvailableClashProfiles()
                            }
                        }
                    ) {
                        VStack(alignment: .leading, spacing: 9) {
                            // Summary + URL reveal toggle
                            HStack(spacing: 8) {
                                let allowedCount = vm.settingsDraft.allowedProfiles.count
                                HStack(spacing: 4.5) {
                                    Circle()
                                        .fill(allowedCount > 0 ? theme.emerald : theme.amber)
                                        .frame(width: 6, height: 6)
                                    Text(allowedCount > 0 ? "已允许 \(allowedCount) 个订阅" : "未配置订阅（默认拦截）")
                                        .font(.system(size: 10.5, weight: .semibold))
                                        .foregroundColor(allowedCount > 0 ? theme.emerald : theme.amber)
                                }
                                .padding(.horizontal, 8)
                                .padding(.vertical, 3)
                                .background(
                                    Capsule().fill(
                                        (allowedCount > 0 ? theme.emerald : theme.amber)
                                            .opacity(theme.isDark ? 0.16 : 0.10)
                                    )
                                )

                                if allowedCount == 0 && (vm.availableClashProfiles.contains(where: \.isCurrent) || vm.env.currentProfileUID != nil) {
                                    Button {
                                        withAnimation(.spring(response: 0.22, dampingFraction: 0.85)) {
                                            vm.addCurrentSubscriptionFromClash()
                                        }
                                    } label: {
                                        Text("一键勾选当前")
                                            .font(.system(size: 10.2, weight: .semibold))
                                            .foregroundColor(theme.brandTeal)
                                            .padding(.horizontal, 7.5)
                                            .padding(.vertical, 2.5)
                                            .background(Capsule().fill(theme.brandTeal.opacity(theme.isDark ? 0.18 : 0.11)))
                                    }
                                    .buttonStyle(.plain)
                                } else {
                                    Text("切换任一已选订阅均可通过")
                                        .font(.system(size: 10.2))
                                        .foregroundColor(theme.tertiaryText)
                                        .lineLimit(1)
                                }

                                Spacer()

                                Button {
                                    vm.revealSubscriptionURL.toggle()
                                } label: {
                                    HStack(spacing: 3) {
                                        Image(systemName: vm.revealSubscriptionURL ? "eye.slash" : "eye")
                                            .font(.system(size: 10))
                                        Text(vm.revealSubscriptionURL ? "隐藏地址" : "显示地址")
                                            .font(.system(size: 10.2, weight: .medium))
                                    }
                                    .foregroundColor(theme.brandGlacier)
                                }
                                .buttonStyle(.plain)
                            }

                            // 1) Multi-select from detected Clash Verge / Mihomo Party subscriptions
                            if !vm.availableClashProfiles.isEmpty {
                                VStack(alignment: .leading, spacing: 5.5) {
                                    Text("从 Clash 已导入订阅多选")
                                        .font(.system(size: 10.2, weight: .semibold))
                                        .foregroundColor(theme.secondaryText)

                                    VStack(spacing: 5.5) {
                                        ForEach(vm.availableClashProfiles) { profile in
                                            clashSubscriptionOptionRow(profile)
                                        }
                                    }
                                }
                            } else {
                                HStack(spacing: 6) {
                                    Image(systemName: "info.circle")
                                        .font(.system(size: 10.5))
                                        .foregroundColor(theme.tertiaryText)
                                    Text("未读取到本地 Clash 订阅列表，可直接在下方手动添加多个订阅")
                                        .font(.system(size: 10.5))
                                        .foregroundColor(theme.secondaryText)
                                }
                                .padding(.horizontal, 9)
                                .padding(.vertical, 6.5)
                                .frame(maxWidth: .infinity, alignment: .leading)
                                .background(RoundedRectangle(cornerRadius: 8.5, style: .continuous).fill(theme.cardSubtle))
                            }

                            // 2) Manual / extra entries not in current Clash profiles.yaml
                            if !vm.manualAllowedProfiles.isEmpty {
                                VStack(alignment: .leading, spacing: 5.5) {
                                    Text("手动添加的白名单订阅")
                                        .font(.system(size: 10.2, weight: .semibold))
                                        .foregroundColor(theme.secondaryText)

                                    VStack(spacing: 5.5) {
                                        ForEach(vm.manualAllowedProfiles) { entry in
                                            manualAllowedSubscriptionRow(entry)
                                        }
                                    }
                                }
                            }

                            // 3) Inline toggle + form to manually add additional subscription URLs
                            if vm.showManualSubscriptionForm {
                                manualSubscriptionAddForm
                                    .transition(.opacity.combined(with: .move(edge: .top)))
                            } else {
                                Button {
                                    withAnimation(.spring(response: 0.24, dampingFraction: 0.86)) {
                                        vm.showManualSubscriptionForm = true
                                    }
                                } label: {
                                    HStack(spacing: 5) {
                                        Image(systemName: "plus.circle.fill")
                                            .font(.system(size: 11.5, weight: .semibold))
                                        Text("手动添加订阅地址")
                                            .font(.system(size: 11, weight: .semibold))
                                    }
                                    .foregroundColor(theme.brandGlacier)
                                    .padding(.horizontal, 10)
                                    .padding(.vertical, 5.5)
                                    .frame(maxWidth: .infinity, alignment: .center)
                                    .background(
                                        RoundedRectangle(cornerRadius: 9, style: .continuous)
                                            .fill(theme.brandGlacier.opacity(theme.isDark ? 0.13 : 0.075))
                                    )
                                    .overlay(
                                        RoundedRectangle(cornerRadius: 9, style: .continuous)
                                            .strokeBorder(
                                                theme.brandGlacier.opacity(0.32),
                                                style: StrokeStyle(lineWidth: 0.85, dash: [4, 3])
                                            )
                                    )
                                }
                                .buttonStyle(TactileScaleStyle())
                            }

                            Rectangle().fill(theme.divider).frame(height: 0.7).padding(.vertical, 1)

                            switchRow(
                                title: "强制要求 Clash 全局模式",
                                subtitle: "防止规则分流导致业务域名意外直连",
                                isOn: $vm.settingsDraft.requireGlobalMode
                            )
                            switchRow(
                                title: "要求 LuLu 防火墙激活与规则合规",
                                subtitle: "实读 LuLu 开关与规则表，内核级封死一切非 17897 连接",
                                isOn: $vm.settingsDraft.requireLuLu
                            )
                            switchRow(
                                title: "强制关闭 LuLu Allow Localhost（锁死 17897）",
                                subtitle: "防止脱管桌面端或终端直开 claude 绕过门禁偷走 127.0.0.1:7897",
                                isOn: $vm.settingsDraft.requireLuLuStrictLocalhost
                            )
                            .disabled(!vm.settingsDraft.requireLuLu)
                            .opacity(vm.settingsDraft.requireLuLu ? 1.0 : 0.45)
                        }
                    }

                    // Card 4: Terminal Launch Preference (Custom Ceramic Segmented Control)
                    settingsCard(title: "终端启动偏好", icon: "terminal") {
                        HStack {
                            Text("Claude Code 终端")
                                .font(.system(size: 12, weight: .medium))
                                .foregroundColor(theme.primaryText)
                            Spacer()
                            HStack(spacing: 2) {
                                ForEach(TerminalChoice.allCases) { choice in
                                    let active = (vm.settingsDraft.terminalChoice == choice)
                                    Button {
                                        withAnimation(.spring(response: 0.22, dampingFraction: 0.84)) {
                                            vm.settingsDraft.terminalChoice = choice
                                        }
                                    } label: {
                                        Text(choice.displayName)
                                            .font(.system(size: 11, weight: active ? .semibold : .medium))
                                            .foregroundColor(active ? theme.primaryText : theme.secondaryText)
                                            .padding(.horizontal, 10)
                                            .padding(.vertical, 5)
                                            .background {
                                                if active {
                                                    RoundedRectangle(cornerRadius: 6.5, style: .continuous)
                                                        .fill(theme.cardElevated)
                                                        .shadow(color: theme.cardShadow, radius: 2.5, x: 0, y: 1)
                                                        .overlay(
                                                            RoundedRectangle(cornerRadius: 6.5, style: .continuous)
                                                                .stroke(theme.cardBorder.opacity(0.65), lineWidth: 0.6)
                                                        )
                                                        .matchedGeometryEffect(id: "termPick", in: termPickerNS)
                                                }
                                            }
                                    }
                                    .buttonStyle(.plain)
                                }
                            }
                            .padding(2.5)
                            .background(
                                RoundedRectangle(cornerRadius: 8.5, style: .continuous)
                                    .fill(theme.recessedTrack)
                            )
                        }
                    }
                }
                .padding(.horizontal, 18)
                .padding(.vertical, 14)
            }

            Rectangle().fill(theme.divider).frame(height: 0.75)

            // 3. Pinned Bottom Action Bar
            HStack(spacing: 10) {
                Spacer()
                Button {
                    vm.showSettings = false
                } label: {
                    Text("取消")
                        .font(.system(size: 12.2, weight: .medium))
                        .foregroundColor(theme.secondaryText)
                        .padding(.horizontal, 14)
                        .padding(.vertical, 6.5)
                        .background(RoundedRectangle(cornerRadius: 8.5, style: .continuous).fill(theme.cardSubtle))
                        .overlay(RoundedRectangle(cornerRadius: 8.5, style: .continuous).stroke(theme.cardBorder, lineWidth: 0.75))
                }
                .buttonStyle(TactileScaleStyle())
                .keyboardShortcut(.cancelAction)

                Button {
                    vm.saveSettingsDraftAndRecheck()
                } label: {
                    Text("保存并重新检测")
                        .font(.system(size: 12.5, weight: .bold))
                        .foregroundColor(.white)
                        .padding(.horizontal, 16)
                        .padding(.vertical, 6.5)
                        .background(
                            RoundedRectangle(cornerRadius: 8.5, style: .continuous)
                                .fill(LinearGradient(colors: [theme.ctaStart, theme.ctaEnd], startPoint: .leading, endPoint: .trailing))
                        )
                        .shadow(color: theme.brandTeal.opacity(0.28), radius: 6, x: 0, y: 2)
                }
                .buttonStyle(TactileScaleStyle())
                .keyboardShortcut(.defaultAction)
            }
            .padding(.horizontal, 20)
            .padding(.vertical, 12)
            .background(theme.cardSurface)
        }
        .frame(width: 580, height: 720)
        .background(theme.stageCanvas)
    }

    private func subscriptionDisplaySubtitle(url: String, host: String) -> String {
        let trimmedURL = url.trimmingCharacters(in: .whitespacesAndNewlines)
        if !trimmedURL.isEmpty {
            return vm.revealSubscriptionURL ? trimmedURL : CheckEngine.maskSubscriptionURL(trimmedURL)
        }
        let trimmedHost = host.trimmingCharacters(in: .whitespacesAndNewlines)
        if !trimmedHost.isEmpty {
            let hostText = vm.revealSubscriptionURL ? trimmedHost : IPMasker.maskPublicIPs(trimmedHost)
            return "按服务器匹配：\(hostText)"
        }
        return "按订阅 UID / 名称匹配"
    }

    private func clashSubscriptionOptionRow(_ profile: ClashProfileInfo) -> some View {
        let selected = vm.isClashProfileSelected(profile)
        return Button {
            withAnimation(.spring(response: 0.22, dampingFraction: 0.85)) {
                vm.toggleClashProfileSelection(profile)
            }
        } label: {
            HStack(spacing: 9.5) {
                ZStack {
                    RoundedRectangle(cornerRadius: 5.5, style: .continuous)
                        .fill(
                            selected
                                ? LinearGradient(colors: [theme.ctaStart, theme.brandTeal], startPoint: .topLeading, endPoint: .bottomTrailing)
                                : LinearGradient(colors: [theme.cardSurface, theme.cardSurface], startPoint: .topLeading, endPoint: .bottomTrailing)
                        )
                        .frame(width: 18, height: 18)
                        .overlay(
                            RoundedRectangle(cornerRadius: 5.5, style: .continuous)
                                .stroke(selected ? Color.white.opacity(0.22) : theme.cardBorder, lineWidth: 0.9)
                        )
                    if selected {
                        Image(systemName: "checkmark")
                            .font(.system(size: 9.5, weight: .bold))
                            .foregroundColor(.white)
                    }
                }

                VStack(alignment: .leading, spacing: 2) {
                    HStack(spacing: 5.5) {
                        Text(profile.displayName)
                            .font(.system(size: 11.8, weight: selected ? .bold : .semibold))
                            .foregroundColor(theme.primaryText)
                            .lineLimit(1)

                        if profile.isCurrent {
                            Text("当前使用")
                                .font(.system(size: 9.2, weight: .bold))
                                .foregroundColor(theme.brandGlacier)
                                .padding(.horizontal, 5.5)
                                .padding(.vertical, 1.5)
                                .background(Capsule().fill(theme.brandGlacier.opacity(theme.isDark ? 0.19 : 0.11)))
                        }

                        if !profile.uid.isEmpty {
                            Text(profile.uid)
                                .font(.system(size: 9.6, weight: .medium, design: .monospaced))
                                .foregroundColor(theme.tertiaryText)
                                .lineLimit(1)
                        }
                    }

                    Text(subscriptionDisplaySubtitle(url: profile.url, host: profile.host))
                        .font(.system(size: 10.2, design: .monospaced))
                        .foregroundColor(theme.secondaryText)
                        .lineLimit(1)
                        .truncationMode(.middle)
                }

                Spacer(minLength: 4)

                if selected {
                    Text("已允许")
                        .font(.system(size: 9.8, weight: .semibold))
                        .foregroundColor(theme.emerald)
                        .padding(.horizontal, 6.5)
                        .padding(.vertical, 2)
                        .background(Capsule().fill(theme.emerald.opacity(theme.isDark ? 0.16 : 0.10)))
                }
            }
            .padding(.horizontal, 10)
            .padding(.vertical, 6.5)
            .background(
                RoundedRectangle(cornerRadius: 10, style: .continuous)
                    .fill(selected ? theme.brandTeal.opacity(theme.isDark ? 0.13 : 0.075) : theme.cardSubtle)
            )
            .overlay(
                RoundedRectangle(cornerRadius: 10, style: .continuous)
                    .stroke(selected ? theme.brandTeal.opacity(0.46) : theme.cardBorder.opacity(0.60), lineWidth: selected ? 1.05 : 0.75)
            )
        }
        .buttonStyle(.plain)
    }

    private func manualAllowedSubscriptionRow(_ entry: AllowedSubscriptionProfile) -> some View {
        HStack(spacing: 9) {
            ZStack {
                RoundedRectangle(cornerRadius: 5.5, style: .continuous)
                    .fill(theme.brandGlacier.opacity(theme.isDark ? 0.22 : 0.13))
                    .frame(width: 18, height: 18)
                Image(systemName: "link")
                    .font(.system(size: 9.5, weight: .bold))
                    .foregroundColor(theme.brandGlacier)
            }

            VStack(alignment: .leading, spacing: 2) {
                HStack(spacing: 5.5) {
                    Text(entry.displayTitle)
                        .font(.system(size: 11.6, weight: .semibold))
                        .foregroundColor(theme.primaryText)
                        .lineLimit(1)
                    Text("手动")
                        .font(.system(size: 9.2, weight: .semibold))
                        .foregroundColor(theme.secondaryText)
                        .padding(.horizontal, 5)
                        .padding(.vertical, 1)
                        .background(Capsule().fill(theme.badgeBackground))
                    if !entry.uid.isEmpty {
                        Text(entry.uid)
                            .font(.system(size: 9.5, design: .monospaced))
                            .foregroundColor(theme.tertiaryText)
                            .lineLimit(1)
                    }
                }
                Text(subscriptionDisplaySubtitle(url: entry.url, host: entry.effectiveHost))
                    .font(.system(size: 10.2, design: .monospaced))
                    .foregroundColor(theme.secondaryText)
                    .lineLimit(1)
                    .truncationMode(.middle)
            }

            Spacer(minLength: 4)

            Button {
                withAnimation(.easeInOut(duration: 0.18)) {
                    vm.removeAllowedProfile(id: entry.id)
                }
            } label: {
                Image(systemName: "xmark.circle.fill")
                    .font(.system(size: 13.5))
                    .foregroundColor(theme.tertiaryText)
            }
            .buttonStyle(.plain)
            .help("从白名单移除此订阅")
        }
        .padding(.horizontal, 10)
        .padding(.vertical, 7.5)
        .background(
            RoundedRectangle(cornerRadius: 10, style: .continuous)
                .fill(theme.brandGlacier.opacity(theme.isDark ? 0.10 : 0.055))
        )
        .overlay(
            RoundedRectangle(cornerRadius: 10, style: .continuous)
                .stroke(theme.brandGlacier.opacity(0.32), lineWidth: 0.85)
        )
    }

    private var manualSubscriptionAddForm: some View {
        VStack(alignment: .leading, spacing: 8) {
            HStack {
                Text("新增自定义订阅规则")
                    .font(.system(size: 10.8, weight: .bold))
                    .foregroundColor(theme.primaryText)
                Spacer()
                Button {
                    withAnimation(.easeInOut(duration: 0.18)) {
                        vm.clearManualSubscriptionInputs()
                        vm.showManualSubscriptionForm = false
                    }
                } label: {
                    Text("收起")
                        .font(.system(size: 10.2, weight: .medium))
                        .foregroundColor(theme.secondaryText)
                }
                .buttonStyle(.plain)
            }

            VStack(alignment: .leading, spacing: 3) {
                Text("订阅地址（URL，优先精确核验）")
                    .font(.system(size: 10.2, weight: .medium))
                    .foregroundColor(theme.secondaryText)
                Group {
                    if vm.revealSubscriptionURL {
                        TextField("http://<订阅服务器>:<端口>/sub-...", text: $vm.manualSubURL)
                    } else {
                        SecureField("http://<订阅服务器>:<端口>/sub-...", text: $vm.manualSubURL)
                    }
                }
                .textFieldStyle(.roundedBorder)
                .font(.system(size: 11.4, design: .monospaced))
            }

            HStack(spacing: 8) {
                settingsField("名称（可选）", placeholder: "例如 专线-主线路", text: $vm.manualSubName)
                    .frame(width: 145)
                settingsField("服务器 IP/域名（回退）", placeholder: "自动提取", text: $vm.manualSubHost)
                settingsField("UID（可选）", placeholder: "可选", text: $vm.manualSubUID)
                    .frame(width: 115)
            }

            HStack {
                Spacer()
                Button {
                    withAnimation(.spring(response: 0.22, dampingFraction: 0.86)) {
                        vm.commitManualSubscription()
                    }
                } label: {
                    HStack(spacing: 4) {
                        Image(systemName: "plus")
                            .font(.system(size: 10, weight: .bold))
                        Text("添加到白名单")
                            .font(.system(size: 11, weight: .semibold))
                    }
                    .foregroundColor(vm.canCommitManualSubscription ? .white : theme.tertiaryText)
                    .padding(.horizontal, 11)
                    .padding(.vertical, 5)
                    .background(
                        RoundedRectangle(cornerRadius: 7.5, style: .continuous)
                            .fill(
                                vm.canCommitManualSubscription
                                    ? LinearGradient(colors: [theme.ctaStart, theme.ctaEnd], startPoint: .leading, endPoint: .trailing)
                                    : LinearGradient(colors: [theme.recessedTrack, theme.recessedTrack], startPoint: .leading, endPoint: .trailing)
                            )
                    )
                }
                .buttonStyle(TactileScaleStyle())
                .disabled(!vm.canCommitManualSubscription)
            }
        }
        .padding(10)
        .background(
            RoundedRectangle(cornerRadius: 10, style: .continuous)
                .fill(theme.cardSubtle)
        )
        .overlay(
            RoundedRectangle(cornerRadius: 10, style: .continuous)
                .stroke(theme.cardBorder, lineWidth: 0.8)
        )
    }

    private func switchRow(title: String, subtitle: String, isOn: Binding<Bool>) -> some View {
        HStack {
            VStack(alignment: .leading, spacing: 1) {
                Text(title)
                    .font(.system(size: 11.8, weight: .medium))
                    .foregroundColor(theme.primaryText)
                Text(subtitle)
                    .font(.system(size: 10))
                    .foregroundColor(theme.secondaryText)
            }
            Spacer()
            AegisToggleSwitch(isOn: isOn, theme: theme)
        }
    }

    private func settingsCard<Content: View>(
        title: String,
        icon: String,
        trailingActionTitle: String? = nil,
        trailingActionIcon: String = "arrow.down.doc",
        trailingAction: (() -> Void)? = nil,
        @ViewBuilder content: () -> Content
    ) -> some View {
        VStack(alignment: .leading, spacing: 9) {
            HStack(spacing: 6) {
                Image(systemName: icon)
                    .font(.system(size: 11, weight: .semibold))
                    .foregroundColor(theme.brandTeal)
                Text(title)
                    .font(.system(size: 12, weight: .bold))
                    .foregroundColor(theme.primaryText)
                Spacer()
                if let actionTitle = trailingActionTitle, let action = trailingAction {
                    Button(action: action) {
                        HStack(spacing: 3.5) {
                            Image(systemName: trailingActionIcon)
                                .font(.system(size: 9.5, weight: .semibold))
                            Text(actionTitle)
                                .font(.system(size: 10.2, weight: .semibold))
                        }
                        .foregroundColor(theme.brandGlacier)
                        .padding(.horizontal, 8)
                        .padding(.vertical, 3)
                        .background(Capsule().fill(theme.brandGlacier.opacity(theme.isDark ? 0.16 : 0.10)))
                    }
                    .buttonStyle(TactileScaleStyle())
                }
            }
            content()
        }
        .padding(.horizontal, 12)
        .padding(.vertical, 10)
        .frame(maxWidth: .infinity, alignment: .leading)
        .background(RoundedRectangle(cornerRadius: 12.5, style: .continuous).fill(theme.cardSurface))
        .overlay(RoundedRectangle(cornerRadius: 12.5, style: .continuous).stroke(theme.cardBorder, lineWidth: 0.8))
    }

    private func settingsField(_ label: String, placeholder: String = "", text: Binding<String>) -> some View {
        VStack(alignment: .leading, spacing: 3) {
            Text(label)
                .font(.system(size: 10.5, weight: .medium))
                .foregroundColor(theme.secondaryText)
            TextField(placeholder, text: text)
                .textFieldStyle(.roundedBorder)
                .font(.system(size: 11.6, design: .monospaced))
        }
    }
}

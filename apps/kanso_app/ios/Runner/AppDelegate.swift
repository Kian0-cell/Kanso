import Flutter
import NetworkExtension
import UIKit
import UserNotifications

@main
@objc class AppDelegate: FlutterAppDelegate {
    private var vpnChannel: FlutterMethodChannel?
    private var a11yChannel: FlutterMethodChannel?
    private var channelsRegistered = false
    private var tabBarFactoryRegistered = false

    override func application(
        _ application: UIApplication,
        didFinishLaunchingWithOptions launchOptions: [UIApplication.LaunchOptionsKey: Any]?
    ) -> Bool {
        GeneratedPluginRegistrant.register(with: self)
        UNUserNotificationCenter.current().delegate = self
        ensureNativeTabBarRegistered()
        ensureChannelsRegistered()
        return super.application(application, didFinishLaunchingWithOptions: launchOptions)
    }

    override func applicationDidBecomeActive(_ application: UIApplication) {
        super.applicationDidBecomeActive(application)
        ensureNativeTabBarRegistered()
        ensureChannelsRegistered()
    }

    private func ensureNativeTabBarRegistered() {
        guard !tabBarFactoryRegistered,
              let registrar = self.registrar(forPlugin: "KansoIosLiquidGlassTabBar") else {
            return
        }
        tabBarFactoryRegistered = true
        registrar.register(
            KansoIosLiquidGlassTabBarFactory(messenger: registrar.messenger()),
            withId: "com.kanso.app/ios_liquid_glass_tab_bar"
        )
    }

    /// Works reliably under both legacy UIApplicationDelegate and Flutter 3.50 UISceneDelegate.
    private func resolveBinaryMessenger() -> FlutterBinaryMessenger? {
        if let controller = window?.rootViewController as? FlutterViewController {
            return controller.binaryMessenger
        }
        if #available(iOS 13.0, *) {
            for scene in UIApplication.shared.connectedScenes {
                if let windowScene = scene as? UIWindowScene {
                    for win in windowScene.windows {
                        if let controller = win.rootViewController as? FlutterViewController {
                            return controller.binaryMessenger
                        }
                    }
                }
            }
        }
        if let registrar = self.registrar(forPlugin: "KansoNativeBridge") {
            return registrar.messenger()
        }
        return nil
    }

    private func ensureChannelsRegistered() {
        guard !channelsRegistered, let messenger = resolveBinaryMessenger() else { return }
        channelsRegistered = true

        let a11y = FlutterMethodChannel(
            name: "com.kanso.app/accessibility",
            binaryMessenger: messenger
        )
        a11y.setMethodCallHandler { call, result in
            if call.method == "isReduceTransparencyEnabled" {
                result(UIAccessibility.isReduceTransparencyEnabled)
            } else {
                result(FlutterMethodNotImplemented)
            }
        }
        self.a11yChannel = a11y

        let vpn = FlutterMethodChannel(
            name: "com.kanso.app/vpn",
            binaryMessenger: messenger
        )
        vpn.setMethodCallHandler { [weak self] call, result in
            guard let self else {
                result(FlutterError(code: "DEALLOCATED", message: "AppDelegate released", details: nil))
                return
            }
            switch call.method {
            case "requestNotificationPermission":
                self.requestNotificationPermission(result: result)
            case "showLocalNotification":
                let args = call.arguments as? [String: Any] ?? [:]
                self.showLocalNotification(args: args, result: result)
            case "requestVpnPermission":
                self.requestVpnPermission(result: result)
            case "startVpnTunnel":
                let args = call.arguments as? [String: Any] ?? [:]
                self.startVpnTunnel(args: args, result: result)
            case "stopVpnTunnel":
                self.stopVpnTunnel(result: result)
            case "getVpnStatus":
                self.getVpnStatus(result: result)
            default:
                result(FlutterMethodNotImplemented)
            }
        }
        self.vpnChannel = vpn
    }

    // Show local notification banners even while Kanso is in the foreground.
    override func userNotificationCenter(
        _ center: UNUserNotificationCenter,
        willPresent notification: UNNotification,
        withCompletionHandler completionHandler: @escaping (UNNotificationPresentationOptions) -> Void
    ) {
        if #available(iOS 14.0, *) {
            completionHandler([.banner, .list, .sound, .badge])
        } else {
            completionHandler([.alert, .sound, .badge])
        }
    }

    /// Triggers the native iOS "Kanso Would Like to Send You Notifications" system alert.
    private func requestNotificationPermission(result: @escaping FlutterResult) {
        let center = UNUserNotificationCenter.current()
        center.requestAuthorization(options: [.alert, .sound, .badge]) { granted, error in
            DispatchQueue.main.async {
                if let error {
                    result(FlutterError(
                        code: "NOTIFICATION_AUTH_FAILED",
                        message: error.localizedDescription,
                        details: nil
                    ))
                    return
                }
                result(granted)
            }
        }
    }

    /// Schedules an immediate local notification banner (e.g. VPN connected / disconnected).
    private func showLocalNotification(args: [String: Any], result: @escaping FlutterResult) {
        let title = (args["title"] as? String) ?? "Kanso"
        let body = (args["body"] as? String) ?? ""
        let content = UNMutableNotificationContent()
        content.title = title
        content.body = body
        content.sound = .default

        let request = UNNotificationRequest(
            identifier: "kanso.status.\(Int(Date().timeIntervalSince1970))",
            content: content,
            trigger: nil
        )
        UNUserNotificationCenter.current().add(request) { error in
            DispatchQueue.main.async {
                if let error {
                    result(FlutterError(
                        code: "NOTIFICATION_POST_FAILED",
                        message: error.localizedDescription,
                        details: nil
                    ))
                    return
                }
                result(true)
            }
        }
    }

    private func tunnelBundleId() -> String {
        let base = Bundle.main.bundleIdentifier ?? "com.kanso.app.kansoApp"
        return "\(base).KansoTunnel"
    }

    private func loadOrCreateManager(completion: @escaping (NETunnelProviderManager?, Error?) -> Void) {
        NETunnelProviderManager.loadAllFromPreferences { managers, error in
            if let error {
                completion(nil, error)
                return
            }
            let manager = managers?.first ?? NETunnelProviderManager()
            completion(manager, nil)
        }
    }

    /// Triggers the native iOS "Allow Kanso to Add VPN Configurations" system permission prompt
    /// if no VPN profile has been granted yet.
    private func requestVpnPermission(result: @escaping FlutterResult) {
        loadOrCreateManager { [weak self] manager, error in
            guard let self else { return }
            if let error {
                DispatchQueue.main.async {
                    result(FlutterError(code: "VPN_LOAD_FAILED", message: error.localizedDescription, details: nil))
                }
                return
            }
            guard let manager else {
                DispatchQueue.main.async {
                    result(FlutterError(code: "VPN_NO_MANAGER", message: "Failed to initialize NETunnelProviderManager", details: nil))
                }
                return
            }

            let proto = (manager.protocolConfiguration as? NETunnelProviderProtocol) ?? NETunnelProviderProtocol()
            proto.providerBundleIdentifier = self.tunnelBundleId()
            proto.serverAddress = "Kanso"
            if proto.providerConfiguration == nil {
                proto.providerConfiguration = [:]
            }
            manager.protocolConfiguration = proto
            manager.localizedDescription = "Kanso"
            manager.isEnabled = true

            manager.saveToPreferences { saveErr in
                if let saveErr {
                    DispatchQueue.main.async {
                        result(FlutterError(
                            code: "VPN_PERMISSION_DENIED",
                            message: saveErr.localizedDescription,
                            details: nil
                        ))
                    }
                    return
                }
                manager.loadFromPreferences { loadErr in
                    DispatchQueue.main.async {
                        if let loadErr {
                            result(FlutterError(
                                code: "VPN_RELOAD_FAILED",
                                message: loadErr.localizedDescription,
                                details: nil
                            ))
                            return
                        }
                        result(true)
                    }
                }
            }
        }
    }

    private func startVpnTunnel(args: [String: Any], result: @escaping FlutterResult) {
        loadOrCreateManager { [weak self] manager, error in
            guard let self else { return }
            if let error {
                DispatchQueue.main.async {
                    result(FlutterError(code: "VPN_LOAD_FAILED", message: error.localizedDescription, details: nil))
                }
                return
            }
            guard let manager else {
                DispatchQueue.main.async {
                    result(FlutterError(code: "VPN_NO_MANAGER", message: "NETunnelProviderManager unavailable", details: nil))
                }
                return
            }

            let proto = (manager.protocolConfiguration as? NETunnelProviderProtocol) ?? NETunnelProviderProtocol()
            proto.providerBundleIdentifier = self.tunnelBundleId()
            proto.serverAddress = "Kanso"
            var providerCfg = proto.providerConfiguration ?? [:]
            let appGroupDir = FileManager.default
                .containerURL(forSecurityApplicationGroupIdentifier: "group.com.kanso.app")?
                .path
            let effectiveSharedDir = appGroupDir
                ?? ((args["sharedDir"] as? String)?.isEmpty == false ? (args["sharedDir"] as! String) : NSTemporaryDirectory())
            try? FileManager.default.createDirectory(atPath: effectiveSharedDir, withIntermediateDirectories: true)
            providerCfg["shared_dir"] = effectiveSharedDir
            if let nodeJson = args["nodeJson"] as? String, !nodeJson.isEmpty {
                providerCfg["node_json"] = nodeJson
                let nodePath = (effectiveSharedDir as NSString).appendingPathComponent("xo-active-node.json")
                if let nodeData = nodeJson.data(using: .utf8) {
                    try? nodeData.write(
                        to: URL(fileURLWithPath: nodePath),
                        options: [.atomic, .completeFileProtectionUntilFirstUserAuthentication]
                    )
                }
            }
            if let manifestPath = args["manifestPath"] as? String {
                providerCfg["manifest_path"] = manifestPath
            }
            if let runMode = args["runMode"] as? Int {
                providerCfg["run_mode"] = NSNumber(value: UInt8(clamping: runMode))
            }
            if let mtu = args["mtu"] as? Int {
                providerCfg["mtu"] = NSNumber(value: mtu)
            }
            if let enableIpv6 = args["enableIpv6"] as? Bool {
                providerCfg["enable_ipv6"] = NSNumber(value: enableIpv6)
            }
            if let includeAll = args["includeAllNetworks"] as? Bool {
                providerCfg["include_all_networks"] = NSNumber(value: includeAll)
                proto.includeAllNetworks = includeAll
            }
            proto.providerConfiguration = providerCfg
            manager.protocolConfiguration = proto
            manager.localizedDescription = "Kanso"
            manager.isEnabled = true

            manager.saveToPreferences { saveErr in
                if let saveErr {
                    DispatchQueue.main.async {
                        result(FlutterError(
                            code: "VPN_PERMISSION_DENIED",
                            message: saveErr.localizedDescription,
                            details: nil
                        ))
                    }
                    return
                }
                manager.loadFromPreferences { loadErr in
                    DispatchQueue.main.async {
                        if let loadErr {
                            result(FlutterError(
                                code: "VPN_RELOAD_FAILED",
                                message: loadErr.localizedDescription,
                                details: nil
                            ))
                            return
                        }
                        if manager.connection.status == .connected || manager.connection.status == .connecting {
                            manager.connection.stopVPNTunnel()
                            DispatchQueue.main.asyncAfter(deadline: .now() + 0.35) {
                                self.startAndAwaitVpnConnection(manager: manager, result: result)
                            }
                        } else {
                            self.startAndAwaitVpnConnection(manager: manager, result: result)
                        }
                    }
                }
            }
        }
    }

    /// Starts the tunnel and waits up to 6s on `NEVPNStatusDidChange` to verify
    /// that `KansoTunnel.appex` genuinely reached `.connected` (status bar VPN icon ON).
    private func startAndAwaitVpnConnection(
        manager: NETunnelProviderManager,
        result: @escaping FlutterResult
    ) {
        var settled = false
        var sawConnecting = false
        var observer: NSObjectProtocol?

        func finish(_ value: Any) {
            guard !settled else { return }
            settled = true
            if let obs = observer {
                NotificationCenter.default.removeObserver(obs)
                observer = nil
            }
            result(value)
        }

        observer = NotificationCenter.default.addObserver(
            forName: .NEVPNStatusDidChange,
            object: manager.connection,
            queue: .main
        ) { _ in
            switch manager.connection.status {
            case .connecting, .reasserting:
                sawConnecting = true
            case .connected:
                finish(true)
            case .disconnected, .invalid:
                guard sawConnecting else { return }
                if #available(iOS 16.0, *) {
                    manager.connection.fetchLastDisconnectError { err in
                        DispatchQueue.main.async {
                            let detail = err?.localizedDescription ?? "KansoTunnel 扩展启动失败或已断开（请确认使用巨魔或带 NetworkExtension 权限的签名安装）"
                            finish(FlutterError(code: "VPN_DISCONNECTED", message: detail, details: nil))
                        }
                    }
                } else {
                    finish(FlutterError(
                        code: "VPN_DISCONNECTED",
                        message: "KansoTunnel 扩展未能保持连接",
                        details: nil
                    ))
                }
            default:
                break
            }
        }

        do {
            try manager.connection.startVPNTunnel()
        } catch {
            finish(FlutterError(
                code: "VPN_START_FAILED",
                message: error.localizedDescription,
                details: nil
            ))
            return
        }

        if manager.connection.status == .connected {
            finish(true)
            return
        }

        DispatchQueue.main.asyncAfter(deadline: .now() + 6.0) {
            if manager.connection.status == .connected {
                finish(true)
            } else {
                finish(FlutterError(
                    code: "VPN_START_TIMEOUT",
                    message: "等待 iOS 系统拉起 KansoTunnel 超时（当前状态：\(manager.connection.status.rawValue)）",
                    details: nil
                ))
            }
        }
    }

    private func stopVpnTunnel(result: @escaping FlutterResult) {
        loadOrCreateManager { manager, error in
            DispatchQueue.main.async {
                if let error {
                    result(FlutterError(code: "VPN_LOAD_FAILED", message: error.localizedDescription, details: nil))
                    return
                }
                manager?.connection.stopVPNTunnel()
                result(true)
            }
        }
    }

    private func getVpnStatus(result: @escaping FlutterResult) {
        loadOrCreateManager { manager, _ in
            DispatchQueue.main.async {
                guard let status = manager?.connection.status else {
                    result("invalid")
                    return
                }
                let label: String
                switch status {
                case .connected:
                    label = "connected"
                case .connecting, .reasserting:
                    label = "connecting"
                case .disconnecting:
                    label = "disconnecting"
                case .disconnected:
                    label = "disconnected"
                case .invalid:
                    label = "invalid"
                @unknown default:
                    label = "disconnected"
                }
                result(label)
            }
        }
    }
}

// MARK: - Native iOS 26/27 Liquid Glass Bottom Tab Bar (iOS-only PlatformView)

final class KansoIosLiquidGlassTabBarFactory: NSObject, FlutterPlatformViewFactory {
    private let messenger: FlutterBinaryMessenger

    init(messenger: FlutterBinaryMessenger) {
        self.messenger = messenger
        super.init()
    }

    func createArgsCodec() -> FlutterMessageCodec & NSObjectProtocol {
        FlutterStandardMessageCodec.sharedInstance()
    }

    func create(
        withFrame frame: CGRect,
        viewIdentifier viewId: Int64,
        arguments args: Any?
    ) -> FlutterPlatformView {
        KansoIosLiquidGlassTabBarView(
            frame: frame,
            viewId: viewId,
            arguments: args as? [String: Any],
            messenger: messenger
        )
    }
}

final class KansoTabBarHostView: UIView {
    var onLayout: (() -> Void)?

    override func layoutSubviews() {
        super.layoutSubviews()
        onLayout?()
    }
}

final class KansoIosLiquidGlassTabBarView: NSObject, FlutterPlatformView {
    private let containerView: KansoTabBarHostView
    private let glassEffectView: UIVisualEffectView
    private let activePillView: UIVisualEffectView
    private let stackView: UIStackView
    private var buttons: [UIButton] = []
    private var selectedIndex: Int = 0
    private var minimized: Bool = false
    private var isDark: Bool = true
    private var accentColor: UIColor = UIColor(red: 0.45, green: 0.65, blue: 1.0, alpha: 1.0)
    private let channel: FlutterMethodChannel

    private let items: [(title: String, symbol: String, selectedSymbol: String)] = [
        ("总览", "square.grid.2x2", "square.grid.2x2.fill"),
        ("节点", "server.rack", "server.rack"),
        ("策略组", "point.3.connected.trianglepath.dotted", "point.3.filled.connected.trianglepath.dotted"),
        ("洞察", "chart.xyaxis.line", "chart.xyaxis.line"),
        ("扩展", "puzzlepiece.extension", "puzzlepiece.extension.fill"),
        ("设置", "gearshape", "gearshape.fill"),
    ]

    init(
        frame: CGRect,
        viewId: Int64,
        arguments args: [String: Any]?,
        messenger: FlutterBinaryMessenger
    ) {
        self.containerView = KansoTabBarHostView(frame: frame)
        self.containerView.backgroundColor = .clear

        // Native iOS 26/27 Liquid Glass effect (`UIGlassEffect`), falling back
        // gracefully to `UIBlurEffect` on older iOS versions.
        let barEffect: UIVisualEffect
        if #available(iOS 26.0, *) {
            let glass = UIGlassEffect(style: .regular)
            glass.isInteractive = true
            barEffect = glass
        } else {
            barEffect = UIBlurEffect(style: .systemChromeMaterial)
        }
        self.glassEffectView = UIVisualEffectView(effect: barEffect)
        self.glassEffectView.clipsToBounds = true
        self.glassEffectView.layer.cornerRadius = 31
        self.glassEffectView.layer.cornerCurve = .continuous

        let pillEffect: UIVisualEffect
        if #available(iOS 26.0, *) {
            let innerGlass = UIGlassEffect(style: .regular)
            innerGlass.isInteractive = true
            pillEffect = innerGlass
        } else {
            pillEffect = UIBlurEffect(style: .systemThinMaterial)
        }
        self.activePillView = UIVisualEffectView(effect: pillEffect)
        self.activePillView.clipsToBounds = true
        self.activePillView.layer.cornerRadius = 24
        self.activePillView.layer.cornerCurve = .continuous
        self.activePillView.isUserInteractionEnabled = false

        self.stackView = UIStackView()
        self.stackView.axis = .horizontal
        self.stackView.distribution = .fillEqually
        self.stackView.alignment = .fill
        self.stackView.spacing = 2

        self.channel = FlutterMethodChannel(
            name: "com.kanso.app/ios_liquid_glass_tab_bar_\(viewId)",
            binaryMessenger: messenger
        )

        super.init()

        if let idx = args?["selectedIndex"] as? Int {
            self.selectedIndex = max(0, min(idx, items.count - 1))
        }
        if let minFlag = args?["minimized"] as? Bool {
            self.minimized = minFlag
        }
        if let darkFlag = args?["isDark"] as? Bool {
            self.isDark = darkFlag
        }
        if let rgb = args?["accentArgb"] as? Int {
            self.accentColor = Self.colorFromArgb(rgb)
        }

        setupHierarchy()
        setupButtons()
        self.containerView.onLayout = { [weak self] in
            self?.syncPillFrame()
        }
        applyAppearance(animated: false)

        channel.setMethodCallHandler { [weak self] call, result in
            guard let self else {
                result(nil)
                return
            }
            if call.method == "updateState", let map = call.arguments as? [String: Any] {
                if let idx = map["selectedIndex"] as? Int {
                    self.selectedIndex = max(0, min(idx, self.items.count - 1))
                }
                if let minFlag = map["minimized"] as? Bool {
                    self.minimized = minFlag
                }
                if let darkFlag = map["isDark"] as? Bool {
                    self.isDark = darkFlag
                }
                if let rgb = map["accentArgb"] as? Int {
                    self.accentColor = Self.colorFromArgb(rgb)
                }
                self.applyAppearance(animated: true)
                result(true)
            } else {
                result(FlutterMethodNotImplemented)
            }
        }
    }

    func view() -> UIView {
        containerView
    }

    private func setupHierarchy() {
        glassEffectView.translatesAutoresizingMaskIntoConstraints = false
        containerView.addSubview(glassEffectView)

        NSLayoutConstraint.activate([
            glassEffectView.leadingAnchor.constraint(equalTo: containerView.leadingAnchor, constant: 12),
            glassEffectView.trailingAnchor.constraint(equalTo: containerView.trailingAnchor, constant: -12),
            glassEffectView.topAnchor.constraint(equalTo: containerView.topAnchor, constant: 2),
            glassEffectView.bottomAnchor.constraint(equalTo: containerView.bottomAnchor, constant: -2),
        ])

        glassEffectView.contentView.addSubview(activePillView)

        stackView.translatesAutoresizingMaskIntoConstraints = false
        glassEffectView.contentView.addSubview(stackView)
        NSLayoutConstraint.activate([
            stackView.leadingAnchor.constraint(equalTo: glassEffectView.contentView.leadingAnchor, constant: 6),
            stackView.trailingAnchor.constraint(equalTo: glassEffectView.contentView.trailingAnchor, constant: -6),
            stackView.topAnchor.constraint(equalTo: glassEffectView.contentView.topAnchor, constant: 5),
            stackView.bottomAnchor.constraint(equalTo: glassEffectView.contentView.bottomAnchor, constant: -5),
        ])
    }

    private func setupButtons() {
        for (idx, item) in items.enumerated() {
            let btn = UIButton(type: .system)
            btn.tag = idx
            btn.addTarget(self, action: #selector(handleTap(_:)), for: .touchUpInside)
            btn.accessibilityLabel = item.title
            buttons.append(btn)
            stackView.addArrangedSubview(btn)
        }
    }

    @objc private func handleTap(_ sender: UIButton) {
        let idx = sender.tag
        guard idx != selectedIndex else { return }
        selectedIndex = idx
        UISelectionFeedbackGenerator().selectionChanged()
        applyAppearance(animated: true)
        channel.invokeMethod("onTabSelected", arguments: idx)
    }

    private func applyAppearance(animated: Bool) {
        containerView.overrideUserInterfaceStyle = isDark ? .dark : .light
        activePillView.contentView.backgroundColor = accentColor.withAlphaComponent(isDark ? 0.18 : 0.14)

        for (idx, btn) in buttons.enumerated() {
            let item = items[idx]
            let selected = idx == selectedIndex
            var cfg = UIButton.Configuration.plain()
            cfg.imagePlacement = .top
            cfg.imagePadding = minimized ? 0 : 2
            cfg.contentInsets = NSDirectionalEdgeInsets(top: 4, leading: 2, bottom: 4, trailing: 2)
            let symbolCfg = UIImage.SymbolConfiguration(pointSize: minimized ? 18 : 16, weight: selected ? .semibold : .regular)
            cfg.image = UIImage(
                systemName: selected ? item.selectedSymbol : item.symbol,
                withConfiguration: symbolCfg
            )
            if !minimized {
                var titleAttr = AttributedString(item.title)
                titleAttr.font = .systemFont(ofSize: 10, weight: selected ? .semibold : .medium)
                cfg.attributedTitle = titleAttr
            }
            cfg.baseForegroundColor = selected
                ? accentColor
                : (isDark ? UIColor.white.withAlphaComponent(0.72) : UIColor.black.withAlphaComponent(0.62))
            btn.configuration = cfg
        }

        let updatePill: () -> Void = { [weak self] in
            self?.syncPillFrame()
        }

        if animated {
            UIView.animate(
                withDuration: 0.34,
                delay: 0,
                usingSpringWithDamping: 0.78,
                initialSpringVelocity: 0.5,
                options: [.allowUserInteraction, .beginFromCurrentState],
                animations: updatePill
            )
        } else {
            DispatchQueue.main.async(execute: updatePill)
        }
    }

    private func syncPillFrame() {
        guard selectedIndex < buttons.count else { return }
        containerView.layoutIfNeeded()
        let target = buttons[selectedIndex]
        guard target.bounds.width > 0, target.bounds.height > 0 else { return }
        let frameInGlass = target.convert(target.bounds, to: glassEffectView.contentView)
        activePillView.frame = frameInGlass
        activePillView.layer.cornerRadius = frameInGlass.height / 2
        glassEffectView.transform = minimized
            ? CGAffineTransform(scaleX: 0.92, y: 0.90)
            : .identity
    }

    private static func colorFromArgb(_ argb: Int) -> UIColor {
        let a = CGFloat((argb >> 24) & 0xFF) / 255.0
        let r = CGFloat((argb >> 16) & 0xFF) / 255.0
        let g = CGFloat((argb >> 8) & 0xFF) / 255.0
        let b = CGFloat(argb & 0xFF) / 255.0
        return UIColor(red: r, green: g, blue: b, alpha: a > 0 ? a : 1.0)
    }
}

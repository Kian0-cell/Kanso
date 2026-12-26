import Flutter
import NetworkExtension
import UIKit
import UserNotifications

@main
@objc class AppDelegate: FlutterAppDelegate, UNUserNotificationCenterDelegate {
    private var vpnChannel: FlutterMethodChannel?
    private var a11yChannel: FlutterMethodChannel?
    private var channelsRegistered = false

    override func application(
        _ application: UIApplication,
        didFinishLaunchingWithOptions launchOptions: [UIApplication.LaunchOptionsKey: Any]?
    ) -> Bool {
        GeneratedPluginRegistrant.register(with: self)
        UNUserNotificationCenter.current().delegate = self
        ensureChannelsRegistered()
        return super.application(application, didFinishLaunchingWithOptions: launchOptions)
    }

    override func applicationDidBecomeActive(_ application: UIApplication) {
        super.applicationDidBecomeActive(application)
        ensureChannelsRegistered()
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
    func userNotificationCenter(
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
            if let sharedDir = args["sharedDir"] as? String, !sharedDir.isEmpty {
                providerCfg["shared_dir"] = sharedDir
            }
            if let manifestPath = args["manifestPath"] as? String {
                providerCfg["manifest_path"] = manifestPath
            }
            if let runMode = args["runMode"] as? Int {
                providerCfg["run_mode"] = UInt8(clamping: runMode)
            }
            if let mtu = args["mtu"] as? Int {
                providerCfg["mtu"] = mtu
            }
            if let enableIpv6 = args["enableIpv6"] as? Bool {
                providerCfg["enable_ipv6"] = enableIpv6
            }
            if let includeAll = args["includeAllNetworks"] as? Bool {
                providerCfg["include_all_networks"] = includeAll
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
                        do {
                            try manager.connection.startVPNTunnel()
                            result(true)
                        } catch {
                            result(FlutterError(
                                code: "VPN_START_FAILED",
                                message: error.localizedDescription,
                                details: nil
                            ))
                        }
                    }
                }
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

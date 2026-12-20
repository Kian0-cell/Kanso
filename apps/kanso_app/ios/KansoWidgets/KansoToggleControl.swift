import AppIntents
import NetworkExtension
import SwiftUI
import WidgetKit

/// Control Center toggle intent driving `NETunnelProviderManager`.
@available(iOS 18.0, *)
public struct ToggleKansoTunnelIntent: SetValueIntent {
    public static var title: LocalizedStringResource = "切换 Kanso 连接"
    public static var isDiscoverable: Bool = true

    @Parameter(title: "连接状态")
    public var value: Bool

    public init() {
        self.value = false
    }

    public init(value: Bool) {
        self.value = value
    }

    public func perform() async throws -> some IntentResult {
        let appGroup = Bundle.main.object(forInfoDictionaryKey: "KANSO_APP_GROUP_ID") as? String
            ?? "group.com.kanso.app"
        let managers = try await NETunnelProviderManager.loadAllFromPreferences()
        if let manager = managers.first {
            if value {
                try manager.connection.startVPNTunnel()
            } else {
                manager.connection.stopVPNTunnel()
            }
        }
        let prev = SharedWidgetState.load(appGroupId: appGroup)
        let next = SharedWidgetState(
            isConnected: value,
            runMode: prev.runMode,
            activeNodeLabel: prev.activeNodeLabel,
            updatedAtUnix: Int64(Date().timeIntervalSince1970)
        )
        next.save(appGroupId: appGroup)
        ControlCenter.shared.reloadControls(ofKind: KansoToggleControl.kind)
        return .result()
    }
}

/// Control Center toggle widget (`Kanso · powered by Xo`).
@available(iOS 18.0, *)
public struct KansoToggleControl: ControlWidget {
    public static let kind: String = "com.kanso.app.control.toggle"

    public init() {}

    public var body: some ControlWidgetConfiguration {
        StaticControlConfiguration(kind: Self.kind) {
            ControlWidgetToggle(
                "Kanso",
                isOn: SharedWidgetState.load(
                    appGroupId: Bundle.main.object(forInfoDictionaryKey: "KANSO_APP_GROUP_ID") as? String
                        ?? "group.com.kanso.app"
                ).isConnected,
                action: ToggleKansoTunnelIntent()
            ) { isOn in
                Label(isOn ? "已连接" : "未连接", systemImage: isOn ? "shield.fill" : "shield")
            }
        }
        .displayName("Kanso 连接开关")
        .description("快速启停 Xo 代理内核隧道。")
    }
}

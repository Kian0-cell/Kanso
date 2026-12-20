import Foundation

/// Lightweight read-only JSON snapshot shared between Kanso host app, KansoTunnel,
/// and KansoWidgets inside the App Group container (`kanso-widget-state.json`).
/// NEVER opens SQLite inside App Group or widget extensions.
public struct SharedWidgetState: Codable, Sendable, Equatable {
    public let isConnected: Bool
    public let runMode: String
    public let activeNodeLabel: String
    public let updatedAtUnix: Int64

    public static let filename = "kanso-widget-state.json"

    public static let placeholder = SharedWidgetState(
        isConnected: false,
        runMode: "分流",
        activeNodeLabel: "—",
        updatedAtUnix: 0
    )

    public static func load(appGroupId: String) -> SharedWidgetState {
        guard
            let container = FileManager.default.containerURL(
                forSecurityApplicationGroupIdentifier: appGroupId
            )
        else {
            return .placeholder
        }
        let url = container.appendingPathComponent(filename)
        guard
            let data = try? Data(contentsOf: url),
            let decoded = try? JSONDecoder().decode(SharedWidgetState.self, from: data)
        else {
            return .placeholder
        }
        return decoded
    }

    public func save(appGroupId: String) {
        guard
            let container = FileManager.default.containerURL(
                forSecurityApplicationGroupIdentifier: appGroupId
            )
        else {
            return
        }
        let url = container.appendingPathComponent(Self.filename)
        let tmp = container.appendingPathComponent(".\(Self.filename).tmp")
        guard let data = try? JSONEncoder().encode(self) else { return }
        do {
            try data.write(to: tmp, options: .atomic)
            _ = try FileManager.default.replaceItemAt(url, withItemAt: tmp)
        } catch {
            try? data.write(to: url, options: .atomic)
        }
    }
}

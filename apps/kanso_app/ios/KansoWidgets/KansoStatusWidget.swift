import SwiftUI
import WidgetKit

struct KansoWidgetEntry: TimelineEntry {
    let date: Date
    let state: SharedWidgetState
}

struct KansoStatusProvider: TimelineProvider {
    private var appGroupId: String {
        Bundle.main.object(forInfoDictionaryKey: "KANSO_APP_GROUP_ID") as? String
            ?? "group.com.kanso.app"
    }

    func placeholder(in context: Context) -> KansoWidgetEntry {
        KansoWidgetEntry(date: .now, state: .placeholder)
    }

    func getSnapshot(in context: Context, completion: @escaping (KansoWidgetEntry) -> Void) {
        completion(KansoWidgetEntry(date: .now, state: SharedWidgetState.load(appGroupId: appGroupId)))
    }

    func getTimeline(in context: Context, completion: @escaping (Timeline<KansoWidgetEntry>) -> Void) {
        let entry = KansoWidgetEntry(date: .now, state: SharedWidgetState.load(appGroupId: appGroupId))
        let next = Calendar.current.date(byAdding: .minute, value: 15, to: .now) ?? .now
        completion(Timeline(entries: [entry], policy: .after(next)))
    }
}

/// Minimal low-saturation status widget (zero SQLite, reads only `kanso-widget-state.json`).
public struct KansoStatusWidget: Widget {
    public let kind: String = "com.kanso.app.widget.status"

    public init() {}

    public var body: some WidgetConfiguration {
        StaticConfiguration(kind: kind, provider: KansoStatusProvider()) { entry in
            VStack(alignment: .leading, spacing: 6) {
                HStack(spacing: 6) {
                    Circle()
                        .fill(entry.state.isConnected ? Color.green : Color.secondary)
                        .frame(width: 6, height: 6)
                    Text("Kanso")
                        .font(.headline)
                }
                Text(entry.state.runMode)
                    .font(.caption)
                    .foregroundStyle(.secondary)
                Text(entry.state.activeNodeLabel)
                    .font(.caption2)
                    .lineLimit(1)
            }
            .padding(12)
            .containerBackground(.fill.tertiary, for: .widget)
        }
        .configurationDisplayName("Kanso 状态")
        .description("显示当前连接状态、分流模式与出口节点。")
        .supportedFamilies([.systemSmall, .systemMedium])
    }
}

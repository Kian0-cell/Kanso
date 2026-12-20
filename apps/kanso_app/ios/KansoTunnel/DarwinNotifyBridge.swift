import CoreFoundation
import Foundation

/// Payload-free Darwin notification doorbell bridge (`CFNotificationCenterGetDarwinNotifyCenter`).
public enum DarwinNotifyBridge {
    public static let stateChanged = "xo.notify.state_changed"
    public static let statsReady = "xo.notify.stats_ready"
    public static let reloadDone = "xo.notify.reload_done"
    public static let warning = "xo.notify.warning"

    public static func post(eventKind: UInt32) {
        let name: String
        switch eventKind {
        case 1: name = stateChanged
        case 2: name = statsReady
        case 3: name = reloadDone
        default: name = warning
        }
        let cfName = CFNotificationName(name as CFString)
        // Per Apple spec: object, userInfo, and options MUST remain nil/0 for Darwin notifications.
        CFNotificationCenterPostNotification(
            CFNotificationCenterGetDarwinNotifyCenter(),
            cfName,
            nil,
            nil,
            false
        )
    }

    public static func post(name: String) {
        let cfName = CFNotificationName(name as CFString)
        CFNotificationCenterPostNotification(
            CFNotificationCenterGetDarwinNotifyCenter(),
            cfName,
            nil,
            nil,
            false
        )
    }
}

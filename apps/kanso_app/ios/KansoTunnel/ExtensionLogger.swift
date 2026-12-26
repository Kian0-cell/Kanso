import Foundation
import os

/// Privacy-preserving logger wrapping `os.Logger` (`privacy: .private` on sensitive fields).
public enum ExtensionLogger {
    private static let logger = Logger(subsystem: "com.kanso.app.kansoApp.KansoTunnel", category: "xo")

    public static func info(_ message: String) {
        logger.info("\(message, privacy: .public)")
    }

    public static func privateInfo(_ label: String, value: String) {
        logger.info("\(label, privacy: .public): \(value, privacy: .private)")
    }

    public static func warn(_ message: String) {
        logger.warning("\(message, privacy: .public)")
    }

    public static func error(_ message: String) {
        logger.error("\(message, privacy: .public)")
    }

    public static func fromRust(level: UInt8, target: String, message: String) {
        switch level {
        case 1: logger.error("[\(target, privacy: .public)] \(message, privacy: .private)")
        case 2: logger.warning("[\(target, privacy: .public)] \(message, privacy: .private)")
        case 3: logger.info("[\(target, privacy: .public)] \(message, privacy: .private)")
        default: logger.debug("[\(target, privacy: .public)] \(message, privacy: .private)")
        }
    }
}

import Foundation

/// Lightweight `handleAppMessage` bridge forwarding small `postcard` control frames
/// to `XoCoreClient` (large timeline streams always travel over `xo.sock`).
public enum AppMessageBridge {
    public static func handle(
        client: XoCoreClient,
        messageData: Data,
        completionHandler: ((Data?) -> Void)?
    ) {
        let resp = client.handleAppMessage(messageData)
        completionHandler?(resp)
    }
}

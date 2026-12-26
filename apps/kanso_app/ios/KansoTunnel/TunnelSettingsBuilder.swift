import Foundation
import NetworkExtension

/// Builds `NEPacketTunnelNetworkSettings` with global DNS capture (`matchDomains = [""]`).
public enum TunnelSettingsBuilder {
    public enum IPv6Strategy: UInt8, Sendable {
        case capture = 0
        case blockPhysicalV6 = 1
        case followNetwork = 2
    }

    public static func build(
        tunnelRemoteAddress: String = "198.18.0.1",
        ipv4Address: String = "198.18.0.2",
        ipv4SubnetMask: String = "255.255.255.252",
        fakeDnsServer: String = "198.18.0.1",
        mtu: Int = 1400,
        ipv6Strategy: IPv6Strategy = .capture,
        includeAllNetworks: Bool = false
    ) -> NEPacketTunnelNetworkSettings {
        let settings = NEPacketTunnelNetworkSettings(tunnelRemoteAddress: tunnelRemoteAddress)
        settings.mtu = NSNumber(value: mtu)

        let v4 = NEIPv4Settings(addresses: [ipv4Address], subnetMasks: [ipv4SubnetMask])
        v4.includedRoutes = [NEIPv4Route.default()]
        v4.excludedRoutes = [
            NEIPv4Route(destinationAddress: "127.0.0.0", subnetMask: "255.0.0.0"),
        ]
        settings.ipv4Settings = v4

        switch ipv6Strategy {
        case .capture:
            let v6 = NEIPv6Settings(addresses: ["fd00::2"], networkPrefixLengths: [126])
            v6.includedRoutes = [NEIPv6Route.default()]
            settings.ipv6Settings = v6
        case .blockPhysicalV6:
            // Assign ULA and claim default route so stray IPv6 cannot leak out physical NIC.
            let v6 = NEIPv6Settings(addresses: ["fd00::2"], networkPrefixLengths: [126])
            v6.includedRoutes = [NEIPv6Route.default()]
            settings.ipv6Settings = v6
        case .followNetwork:
            settings.ipv6Settings = nil
        }

        let dns = NEDNSSettings(servers: [fakeDnsServer])
        dns.matchDomains = [""]
        dns.matchDomainsNoSearch = true
        settings.dnsSettings = dns

        // Note: `includeAllNetworks` is a `Bool` property on `NETunnelProviderProtocol`
        // (configured in `AppDelegate.swift` before starting the tunnel), not on
        // `NEPacketTunnelNetworkSettings` (where iOS 27 uses `IPFamily`).
        _ = includeAllNetworks
        return settings
    }
}

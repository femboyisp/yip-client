import SwiftUI
import YipShared
#if canImport(UIKit)
import UIKit
#endif

public struct MainTabView: View {
    public enum Tab: String, CaseIterable, Identifiable {
        case tunnel = "Tunnel"
        case peers = "Peers"
        case stats = "Stats"
        case settings = "Settings"

        public var id: String { rawValue }

        public var title: String { rawValue }

        public var icon: String {
            switch self {
            case .tunnel:
                return "key.fill"
            case .peers:
                return "point.3.filled.connected.trianglepath.dotted"
            case .stats:
                return "chart.bar.fill"
            case .settings:
                return "gearshape.fill"
            }
        }
    }

    @State private var selectedTab: Tab = .tunnel

    public init() {
        #if canImport(UIKit)
        let appearance = UITabBarAppearance()
        appearance.configureWithOpaqueBackground()
        appearance.backgroundColor = UIColor.black
        appearance.shadowColor = UIColor(hex: 0x1F1F1F)

        let itemAppearance = UITabBarItemAppearance()
        itemAppearance.normal.iconColor = UIColor(hex: 0x888888)
        itemAppearance.normal.titleTextAttributes = [.foregroundColor: UIColor(hex: 0x888888)]
        itemAppearance.selected.iconColor = UIColor(hex: 0xFF6600)
        itemAppearance.selected.titleTextAttributes = [.foregroundColor: UIColor(hex: 0xFF6600)]

        appearance.stackedLayoutAppearance = itemAppearance
        appearance.inlineLayoutAppearance = itemAppearance
        appearance.compactInlineLayoutAppearance = itemAppearance

        UITabBar.appearance().standardAppearance = appearance
        UITabBar.appearance().scrollEdgeAppearance = appearance
        UITabBar.appearance().barTintColor = UIColor.black
        UITabBar.appearance().backgroundColor = UIColor.black
        #endif
    }

    public var body: some View {
        TabView(selection: $selectedTab) {
            TunnelView()
                .tabItem {
                    Label(Tab.tunnel.title, systemImage: Tab.tunnel.icon)
                }
                .tag(Tab.tunnel)

            PeersView()
                .tabItem {
                    Label(Tab.peers.title, systemImage: Tab.peers.icon)
                }
                .tag(Tab.peers)

            StatsView()
                .tabItem {
                    Label(Tab.stats.title, systemImage: Tab.stats.icon)
                }
                .tag(Tab.stats)

            SettingsView()
                .tabItem {
                    Label(Tab.settings.title, systemImage: Tab.settings.icon)
                }
                .tag(Tab.settings)
        }
        .tint(Color.neonOrange)
        .background(Color.oledBlack.ignoresSafeArea())
    }
}

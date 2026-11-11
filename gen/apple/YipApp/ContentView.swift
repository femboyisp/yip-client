import SwiftUI
import WebKit

struct WebViewContainer: UIViewRepresentable {
    func makeUIView(context: Context) -> WKWebView {
        let config = WKWebViewConfiguration()
        config.preferences.setValue(true, forKey: "allowFileAccessFromFileURLs")
        config.setValue(true, forKey: "_allowUniversalAccessFromFileURLs")

        let webView = WKWebView(frame: .zero, configuration: config)
        webView.isOpaque = false
        webView.backgroundColor = .clear
        webView.scrollView.backgroundColor = .clear

        // Attempt loading bundled dist/index.html
        if let distUrl = Bundle.main.url(forResource: "index", withExtension: "html", subdirectory: "dist") {
            let baseDir = distUrl.deletingLastPathComponent()
            webView.loadFileURL(distUrl, allowingReadAccessTo: baseDir)
        } else if let rootUrl = Bundle.main.url(forResource: "index", withExtension: "html") {
            let baseDir = rootUrl.deletingLastPathComponent()
            webView.loadFileURL(rootUrl, allowingReadAccessTo: baseDir)
        } else {
            let fallbackHtml = """
            <!DOCTYPE html>
            <html>
            <head><meta name="viewport" content="width=device-width, initial-scale=1.0">
            <style>body { background: #0b0f19; color: #f1f5f9; font-family: -apple-system, sans-serif; padding: 24px; text-align: center; }</style>
            </head>
            <body>
                <h2>YIP Mesh VPN</h2>
                <p>Native tunnel core ready.</p>
            </body>
            </html>
            """
            webView.loadHTMLString(fallbackHtml, baseURL: nil)
        }
        return webView
    }

    func updateUIView(_ uiView: WKWebView, context: Context) {}
}

public struct ContentView: View {
    @ObservedObject private var vpn = VpnManager.shared

    public init() {}

    public var body: some View {
        ZStack {
            Color(red: 0.04, green: 0.06, blue: 0.10)
                .ignoresSafeArea()

            VStack(spacing: 20) {
                // Top Native Bar
                HStack {
                    VStack(alignment: .leading, spacing: 4) {
                        Text("YIP MESH")
                            .font(.system(size: 20, weight: .bold, design: .monospaced))
                            .foregroundColor(.white)
                        Text(vpn.statusDescription)
                            .font(.system(size: 13, weight: .medium))
                            .foregroundColor(statusColor)
                    }
                    Spacer()

                    Button(action: {
                        vpn.toggleTunnel()
                    }) {
                        Text(vpn.status == .connected ? "DISCONNECT" : "CONNECT")
                            .font(.system(size: 13, weight: .bold, design: .monospaced))
                            .padding(.horizontal, 16)
                            .padding(.vertical, 8)
                            .background(buttonColor)
                            .foregroundColor(.white)
                            .cornerRadius(8)
                    }
                }
                .padding(.horizontal, 20)
                .padding(.top, 10)

                if let err = vpn.lastError {
                    Text(err)
                        .font(.system(size: 12, weight: .medium, design: .monospaced))
                        .foregroundColor(.white)
                        .padding(10)
                        .frame(maxWidth: .infinity, alignment: .leading)
                        .background(Color.red.opacity(0.85))
                        .cornerRadius(8)
                        .padding(.horizontal, 20)
                }

                // Web UI
                WebViewContainer()
                    .frame(maxWidth: .infinity, maxHeight: .infinity)
            }
        }
    }

    private var statusColor: Color {
        switch vpn.status {
        case .connected:
            return .green
        case .connecting, .reasserting:
            return .orange
        case .disconnecting:
            return .yellow
        default:
            return .gray
        }
    }

    private var buttonColor: Color {
        switch vpn.status {
        case .connected:
            return Color.red.opacity(0.8)
        default:
            return Color.blue
        }
    }
}

import SwiftUI
#if canImport(UIKit)
import UIKit
#endif

extension Color {
    public init(hex: UInt, alpha: Double = 1.0) {
        self.init(
            .sRGB,
            red: Double((hex >> 16) & 0xff) / 255.0,
            green: Double((hex >> 8) & 0xff) / 255.0,
            blue: Double(hex & 0xff) / 255.0,
            opacity: alpha
        )
    }

    public static let oledBlack = Color(hex: 0x000000)
    public static let neonOrange = Color(hex: 0xFF6600)
    public static let connectedGreen = Color(hex: 0x00FF88)
    public static let surfaceCard = Color(hex: 0x121212)
    public static let cardBg = Color(hex: 0x121212)
    public static let cardBorder = Color(hex: 0x1F1F1F)
    public static let surfaceElevated = Color(hex: 0x1E1E1E)
    public static let disconnectedGray = Color(hex: 0x8E8E93)
    public static let warningYellow = Color(hex: 0xFFCC00)
    public static let disconnectedRed = Color(hex: 0xFFFF3B30)
    public static let textPrimary = Color(hex: 0xFFFFFF)
    public static let textSecondary = Color(hex: 0x888888)
}

#if canImport(UIKit)
extension UIColor {
    public convenience init(hex: UInt, alpha: CGFloat = 1.0) {
        self.init(
            red: CGFloat((hex >> 16) & 0xff) / 255.0,
            green: CGFloat((hex >> 8) & 0xff) / 255.0,
            blue: CGFloat(hex & 0xff) / 255.0,
            alpha: alpha
        )
    }

    public static let oledBlack = UIColor(hex: 0x000000)
    public static let neonOrange = UIColor(hex: 0xFF6600)
    public static let connectedGreen = UIColor(hex: 0x00FF88)
    public static let surfaceCard = UIColor(hex: 0x121212)
    public static let cardBorder = UIColor(hex: 0x1F1F1F)
    public static let surfaceElevated = UIColor(hex: 0x1E1E1E)
    public static let disconnectedGray = UIColor(hex: 0x8E8E93)
}
#endif

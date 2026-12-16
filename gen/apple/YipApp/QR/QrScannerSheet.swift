import SwiftUI
import YipShared
import AVFoundation
import CoreImage
import PhotosUI
#if os(iOS) && canImport(VisionKit)
import VisionKit
#endif
#if canImport(UIKit)
import UIKit
#elseif canImport(AppKit)
import AppKit
#endif

public struct QrScannerSheet: View {
    @Environment(\.dismiss) private var dismiss
    @ObservedObject private var vpn = VpnManager.shared

    @State private var pendingTicket: ParsedTicket?
    @State private var showManualInput: Bool = false
    @State private var manualInputText: String = ""
    @State private var errorMessage: String?
    @State private var selectedPhotoItem: PhotosPickerItem?

    public init() {}

    private var shouldUseVisionKit: Bool {
        #if os(iOS) && canImport(VisionKit)
        if #available(iOS 16.0, *) {
            return DataScannerView.isScannerAvailable
        }
        #endif
        return false
    }

    public var body: some View {
        ZStack {
            Color.surfaceElevated.ignoresSafeArea()

            ScrollView {
                VStack(spacing: 16) {
                    // Header Bar
                    headerBar

                    // Error Banner if present
                    if let err = errorMessage {
                        errorCard(err)
                    }

                    // Contained 300pt Camera Viewfinder Box
                    cameraCard

                    // Action Buttons Row: From Photos & Manual Input
                    actionButtonsRow

                    // Inline Expandable Manual Input Card
                    if showManualInput {
                        manualInputCard
                    }
                }
                .padding(.horizontal, 20)
                .padding(.vertical, 16)
            }

            // Parameter Verification Confirmation Dialog Overlay
            if let ticket = pendingTicket {
                Color.oledBlack.opacity(0.85).ignoresSafeArea()
                confirmationDialog(ticket)
                    .padding(24)
                    .transition(.scale.combined(with: .opacity))
            }
        }
        .presentationDetents([.fraction(0.85), .large])
        .presentationDragIndicator(.visible)
        .onChange(of: selectedPhotoItem) { _, newItem in
            guard let newItem = newItem else { return }
            Task {
                if let data = try? await newItem.loadTransferable(type: Data.self),
                   let ciImage = CIImage(data: data) {
                    await MainActor.run {
                        decodeImageQr(ciImage)
                        selectedPhotoItem = nil
                    }
                } else {
                    await MainActor.run {
                        selectedPhotoItem = nil
                    }
                }
            }
        }
    }

    // MARK: - Header Bar

    private var headerBar: some View {
        HStack(alignment: .center) {
            HStack(spacing: 12) {
                ZStack {
                    Circle()
                        .fill(Color.surfaceElevated)
                        .frame(width: 36, height: 36)
                        .overlay(Circle().stroke(Color.cardBorder, lineWidth: 1))
                    Image(systemName: "qrcode.viewfinder")
                        .font(.system(size: 20))
                        .foregroundColor(.neonOrange)
                }

                VStack(alignment: .leading, spacing: 2) {
                    Text("Scan QR Ticket")
                        .font(.system(size: 16, weight: .bold))
                        .foregroundColor(.textPrimary)
                    Text("Join mesh via invitation code")
                        .font(.system(size: 13))
                        .foregroundColor(.textSecondary)
                }
            }

            Spacer()

            Button(action: { dismiss() }) {
                ZStack {
                    Circle()
                        .fill(Color.surfaceElevated)
                        .frame(width: 36, height: 36)
                        .overlay(Circle().stroke(Color.cardBorder, lineWidth: 1))
                    Image(systemName: "xmark")
                        .font(.system(size: 14, weight: .bold))
                        .foregroundColor(.textSecondary)
                }
            }
        }
    }

    // MARK: - Error Card

    private func errorCard(_ message: String) -> some View {
        HStack(spacing: 10) {
            Image(systemName: "exclamationmark.triangle.fill")
                .foregroundColor(.disconnectedRed)
                .font(.system(size: 16))
            Text(message)
                .font(.system(size: 12))
                .foregroundColor(.textPrimary)
            Spacer()
            Button(action: {
                errorMessage = nil
            }) {
                Text("Retry")
                    .font(.system(size: 12, weight: .bold))
                    .foregroundColor(.neonOrange)
            }
        }
        .padding(12)
        .background(Color.surfaceCard)
        .cornerRadius(10)
        .overlay(
            RoundedRectangle(cornerRadius: 10)
                .stroke(Color.disconnectedRed, lineWidth: 1)
        )
    }

    // MARK: - Camera Viewfinder Card

    private var cameraCard: some View {
        ZStack {
            // Camera Feed inside 300pt Card
            #if os(iOS) && canImport(VisionKit)
            if shouldUseVisionKit {
                if #available(iOS 16.0, *) {
                    DataScannerView(
                        onScan: { payload in
                            handleScannedPayload(payload)
                        },
                        onError: { error in
                            self.errorMessage = error.localizedDescription
                        }
                    )
                } else {
                    avCaptureFallbackView
                }
            } else {
                avCaptureFallbackView
            }
            #elseif os(iOS)
            avCaptureFallbackView
            #else
            VStack(spacing: 10) {
                Image(systemName: "qrcode.viewfinder")
                    .font(.system(size: 40))
                    .foregroundColor(.neonOrange)
                Text("Select a QR photo or paste a ticket below")
                    .font(.system(size: 12))
                    .foregroundColor(.textSecondary)
            }
            .frame(maxWidth: .infinity, maxHeight: .infinity)
            .background(Color.oledBlack)
            #endif

            // Viewfinder Reticle Overlay with Neon Orange Corner Brackets
            ZStack {
                ReticleBrackets(
                    size: 200,
                    cornerLength: 28,
                    strokeWidth: 3.5,
                    color: .neonOrange
                )

                VStack(spacing: 4) {
                    Spacer()
                    Text("ALIGN QR TICKET")
                        .font(.system(size: 11, weight: .bold, design: .monospaced))
                        .foregroundColor(.neonOrange)
                        .padding(.horizontal, 10)
                        .padding(.vertical, 4)
                        .background(Color.black.opacity(0.65))
                        .cornerRadius(4)
                        .padding(.bottom, 16)
                }
            }
        }
        .frame(height: 300)
        .frame(maxWidth: .infinity)
        .background(Color.surfaceCard)
        .clipShape(RoundedRectangle(cornerRadius: 16))
        .overlay(
            RoundedRectangle(cornerRadius: 16)
                .stroke(Color.cardBorder, lineWidth: 1)
        )
    }

    #if os(iOS)
    private var avCaptureFallbackView: some View {
        AVCaptureView(
            onScan: { payload in
                handleScannedPayload(payload)
            },
            onError: { err in
                self.errorMessage = err
            }
        )
    }
    #endif

    // MARK: - Action Buttons Row

    private var actionButtonsRow: some View {
        HStack(spacing: 10) {
            PhotosPicker(selection: $selectedPhotoItem, matching: .images) {
                HStack(spacing: 8) {
                    Image(systemName: "photo")
                        .font(.system(size: 16))
                        .foregroundColor(.neonOrange)
                    Text("From Photos")
                        .font(.system(size: 13, weight: .medium))
                        .foregroundColor(.textPrimary)
                }
                .frame(maxWidth: .infinity)
                .padding(.vertical, 12)
                .background(Color.surfaceCard)
                .cornerRadius(10)
                .overlay(
                    RoundedRectangle(cornerRadius: 10).stroke(Color.cardBorder, lineWidth: 1)
                )
            }

            Button(action: {
                withAnimation(.spring(response: 0.35, dampingFraction: 0.7)) {
                    showManualInput.toggle()
                }
            }) {
                HStack(spacing: 8) {
                    Image(systemName: "doc.on.clipboard")
                        .font(.system(size: 16))
                        .foregroundColor(showManualInput ? .neonOrange : .textSecondary)
                    Text("Manual Input")
                        .font(.system(size: 13, weight: .medium))
                        .foregroundColor(.textPrimary)
                }
                .frame(maxWidth: .infinity)
                .padding(.vertical, 12)
                .background(Color.surfaceCard)
                .cornerRadius(10)
                .overlay(
                    RoundedRectangle(cornerRadius: 10)
                        .stroke(showManualInput ? Color.neonOrange : Color.cardBorder, lineWidth: 1)
                )
            }
        }
    }

    // MARK: - Inline Manual Input Card

    private var manualInputCard: some View {
        VStack(alignment: .leading, spacing: 10) {
            Text("Paste Ticket Payload or URI")
                .font(.system(size: 12, weight: .medium))
                .foregroundColor(.textSecondary)

            HStack(spacing: 8) {
                TextField("yip://ticket?... or JSON payload", text: $manualInputText)
                    .font(.system(size: 12, design: .monospaced))
                    .foregroundColor(.textPrimary)
                    #if os(iOS)
                    .autocapitalization(.none)
                    #endif
                    .disableAutocorrection(true)

                Button(action: {
                    #if canImport(UIKit)
                    if let clip = UIPasteboard.general.string, !clip.isEmpty {
                        manualInputText = clip
                    }
                    #elseif canImport(AppKit)
                    if let clip = NSPasteboard.general.string(forType: .string), !clip.isEmpty {
                        manualInputText = clip
                    }
                    #endif
                }) {
                    Image(systemName: "doc.on.clipboard")
                        .font(.system(size: 16))
                        .foregroundColor(.neonOrange)
                }
            }
            .padding(12)
            .background(Color.surfaceElevated)
            .cornerRadius(8)
            .overlay(
                RoundedRectangle(cornerRadius: 8).stroke(Color.cardBorder, lineWidth: 1)
            )

            Button(action: {
                let trimmed = manualInputText.trimmingCharacters(in: .whitespacesAndNewlines)
                if !trimmed.isEmpty {
                    handleScannedPayload(trimmed)
                }
            }) {
                Text("Import Ticket")
                    .font(.system(size: 14, weight: .bold))
                    .foregroundColor(.oledBlack)
                    .frame(maxWidth: .infinity)
                    .padding(.vertical, 12)
                    .background(manualInputText.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty ? Color.surfaceElevated : Color.neonOrange)
                    .cornerRadius(8)
            }
            .disabled(manualInputText.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty)
        }
        .padding(14)
        .background(Color.surfaceCard)
        .cornerRadius(12)
        .overlay(
            RoundedRectangle(cornerRadius: 12).stroke(Color.cardBorder, lineWidth: 1)
        )
    }

    // MARK: - Parameter Verification Confirmation Dialog

    private func confirmationDialog(_ ticket: ParsedTicket) -> some View {
        VStack(spacing: 16) {
            HStack(spacing: 8) {
                Image(systemName: "qrcode")
                    .font(.system(size: 22))
                    .foregroundColor(.neonOrange)
                Text("Enroll Mesh Network")
                    .font(.system(size: 17, weight: .bold))
                    .foregroundColor(.textPrimary)
                Spacer()
            }

            VStack(alignment: .leading, spacing: 6) {
                Text("Verify mesh parameters before connecting:")
                    .font(.system(size: 12))
                    .foregroundColor(.textSecondary)

                VStack(spacing: 8) {
                    paramRow(label: "Network", value: ticket.name, valueColor: .neonOrange)
                    paramRow(label: "Network ID", value: ticket.networkId, valueColor: .connectedGreen, isMonospace: true)
                    paramRow(
                        label: "Route Mode",
                        value: RouteMode.from(ticket.routeMode).isAvailable
                            ? ticket.routeMode
                            : "\(ticket.routeMode) (not available yet, connects mesh-only)"
                    )
                    paramRow(
                        label: "Endpoint",
                        value: ticket.endpoint.isEmpty ? "Dynamic Peer Exchange" : ticket.endpoint,
                        isMonospace: !ticket.endpoint.isEmpty
                    )
                    paramRow(label: "Overlay IP", value: ticket.overlayIp, isMonospace: true)
                }
                .padding(12)
                .background(Color.surfaceElevated)
                .cornerRadius(8)
                .overlay(
                    RoundedRectangle(cornerRadius: 8).stroke(Color.cardBorder, lineWidth: 1)
                )
            }

            HStack(spacing: 12) {
                Button(action: {
                    pendingTicket = nil
                }) {
                    Text("Cancel")
                        .font(.system(size: 14, weight: .medium))
                        .foregroundColor(.textSecondary)
                        .frame(maxWidth: .infinity)
                        .padding(.vertical, 12)
                }

                Button(action: {
                    enrollAndDismiss(ticket)
                }) {
                    Text("Enroll & Connect")
                        .font(.system(size: 14, weight: .bold))
                        .foregroundColor(.oledBlack)
                        .frame(maxWidth: .infinity)
                        .padding(.vertical, 12)
                        .background(Color.neonOrange)
                        .cornerRadius(8)
                }
            }
        }
        .padding(20)
        .background(Color.surfaceCard)
        .cornerRadius(16)
        .overlay(
            RoundedRectangle(cornerRadius: 16).stroke(Color.cardBorder, lineWidth: 1)
        )
    }

    private func paramRow(label: String, value: String, valueColor: Color = .textPrimary, isMonospace: Bool = false) -> some View {
        HStack {
            Text(label)
                .font(.system(size: 11))
                .foregroundColor(.textSecondary)
            Spacer()
            Text(value)
                .font(isMonospace ? .system(size: 11, design: .monospaced) : .system(size: 11))
                .foregroundColor(valueColor)
        }
    }

    // MARK: - Actions

    private func handleScannedPayload(_ payload: String) {
        let trimmed = payload.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !trimmed.isEmpty else { return }

        #if canImport(UIKit)
        let generator = UINotificationFeedbackGenerator()
        generator.prepare()
        generator.notificationOccurred(.success)
        #endif

        let result = QrParser.parse(trimmed)
        switch result {
        case .success(let ticket):
            self.errorMessage = nil
            self.pendingTicket = ticket
        case .failure(let err):
            self.errorMessage = err.localizedDescription
        }
    }

    private func enrollAndDismiss(_ ticket: ParsedTicket) {
        vpn.enrollProfile(
            name: ticket.name,
            networkId: ticket.networkId,
            overlayIp: ticket.overlayIp,
            endpoint: ticket.endpoint,
            routeMode: RouteMode.from(ticket.routeMode),
            caPublic: ticket.caPublic,
            cert: ticket.cert,
            roots: ticket.roots,
            localPrivate: ticket.localPrivate,
            memberSignPrivate: ticket.memberSignPrivate,
            obfPsk: ticket.obfPsk,
            controlUrl: ticket.controlUrl,
            controlTicket: ticket.controlTicket
        )
        #if canImport(UIKit)
        let generator = UIImpactFeedbackGenerator(style: .medium)
        generator.prepare()
        generator.impactOccurred()
        #endif
        dismiss()
    }

    private func decodeImageQr(_ ciImage: CIImage) {

        let detector = CIDetector(
            ofType: CIDetectorTypeQRCode,
            context: nil,
            options: [CIDetectorAccuracy: CIDetectorAccuracyHigh]
        )
        let features = detector?.features(in: ciImage) ?? []
        for feature in features {
            if let qr = feature as? CIQRCodeFeature, let message = qr.messageString, !message.isEmpty {
                handleScannedPayload(message)
                return
            }
        }
        errorMessage = "No valid QR ticket detected in photo"
    }
}

// MARK: - Reticle Corner Brackets Shape

public struct ReticleBrackets: View {
    public let size: CGFloat
    public let cornerLength: CGFloat
    public let strokeWidth: CGFloat
    public let color: Color

    public init(size: CGFloat, cornerLength: CGFloat = 28, strokeWidth: CGFloat = 3.5, color: Color = .neonOrange) {
        self.size = size
        self.cornerLength = cornerLength
        self.strokeWidth = strokeWidth
        self.color = color
    }

    public var body: some View {
        Path { path in
            let r: CGFloat = 8

            // Top-Left Corner
            path.move(to: CGPoint(x: 0, y: cornerLength))
            path.addLine(to: CGPoint(x: 0, y: r))
            path.addQuadCurve(to: CGPoint(x: r, y: 0), control: CGPoint(x: 0, y: 0))
            path.addLine(to: CGPoint(x: cornerLength, y: 0))

            // Top-Right Corner
            path.move(to: CGPoint(x: size - cornerLength, y: 0))
            path.addLine(to: CGPoint(x: size - r, y: 0))
            path.addQuadCurve(to: CGPoint(x: size, y: r), control: CGPoint(x: size, y: 0))
            path.addLine(to: CGPoint(x: size, y: cornerLength))

            // Bottom-Right Corner
            path.move(to: CGPoint(x: size, y: size - cornerLength))
            path.addLine(to: CGPoint(x: size, y: size - r))
            path.addQuadCurve(to: CGPoint(x: size - r, y: size), control: CGPoint(x: size, y: size))
            path.addLine(to: CGPoint(x: size - cornerLength, y: size))

            // Bottom-Left Corner
            path.move(to: CGPoint(x: cornerLength, y: size))
            path.addLine(to: CGPoint(x: r, y: size))
            path.addQuadCurve(to: CGPoint(x: 0, y: size - r), control: CGPoint(x: 0, y: size))
            path.addLine(to: CGPoint(x: 0, y: size - cornerLength))
        }
        .stroke(color, style: StrokeStyle(lineWidth: strokeWidth, lineCap: .round, lineJoin: .round))
        .frame(width: size, height: size)
    }
}

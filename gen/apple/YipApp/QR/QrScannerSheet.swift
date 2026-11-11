import SwiftUI
import YipShared
import AVFoundation
import PhotosUI
#if canImport(VisionKit)
import VisionKit
#endif
#if canImport(UIKit)
import UIKit
#endif

public struct QrScannerSheet: View {
    @Environment(\.dismiss) private var dismiss
    @ObservedObject private var vpn = VpnManager.shared

    @State private var pendingTicket: ParsedTicket?
    @State private var showEnrollConfirmation: Bool = false
    @State private var showManualPasteSheet: Bool = false
    @State private var manualInputText: String = ""
    @State private var errorMessage: String?
    @State private var isTorchOn: Bool = false
    @State private var selectedPhotoItem: PhotosPickerItem?

    public init() {}

    private var shouldUseVisionKit: Bool {
        #if canImport(VisionKit)
        if #available(iOS 16.0, *) {
            return DataScannerView.isScannerAvailable
        }
        #endif
        return false
    }

    public var body: some View {
        ZStack {
            Color.oledBlack.ignoresSafeArea()

            // 1. Camera View (VisionKit or AVCapture fallback)
            cameraFeedView

            // 2. Viewfinder Reticle Overlay
            reticleOverlay

            // 3. Header & Controls
            VStack {
                headerControls
                Spacer()
                bottomControls
            }
            .padding(.horizontal, 20)
            .padding(.top, 16)
            .padding(.bottom, 24)

            // 4. Error Banner Overlay
            if let err = errorMessage {
                VStack {
                    errorBanner(err)
                    Spacer()
                }
                .padding(.top, 70)
                .padding(.horizontal, 20)
                .transition(.move(edge: .top).combined(with: .opacity))
            }

            // 5. Enrollment Confirmation Dialog Overlay
            if showEnrollConfirmation, let ticket = pendingTicket {
                Color.oledBlack.opacity(0.85).ignoresSafeArea()
                confirmationCard(ticket)
                    .padding(24)
                    .transition(.scale.combined(with: .opacity))
            }
        }
        .sheet(isPresented: $showManualPasteSheet) {
            manualPasteSheet
        }
        .onChange(of: selectedPhotoItem) { _, newItem in
            guard let newItem = newItem else { return }
            Task {
                if let data = try? await newItem.loadTransferable(type: Data.self),
                   let image = UIImage(data: data) {
                    await MainActor.run {
                        decodeImageQr(image)
                    }
                }
            }
        }
    }

    // MARK: - Camera Feed View

    @ViewBuilder
    private var cameraFeedView: some View {
        #if canImport(VisionKit)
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
                .ignoresSafeArea()
            } else {
                avCaptureFallbackView
            }
        } else {
            avCaptureFallbackView
        }
        #else
        avCaptureFallbackView
        #endif
    }

    private var avCaptureFallbackView: some View {
        AVCaptureView(
            onScan: { payload in
                handleScannedPayload(payload)
            },
            onError: { err in
                self.errorMessage = err
            }
        )
        .ignoresSafeArea()
    }

    // MARK: - Reticle Overlay

    private var reticleOverlay: some View {
        ZStack {
            // Semi-transparent cutout mask
            GeometryReader { proxy in
                let width = proxy.size.width
                let height = proxy.size.height
                let reticleSize: CGFloat = min(width - 80, 280)

                Color.black.opacity(0.65)
                    .mask(
                        ZStack {
                            Rectangle().fill(Color.white)
                            RoundedRectangle(cornerRadius: 16)
                                .frame(width: reticleSize, height: reticleSize)
                                .blendMode(.destinationOut)
                        }
                        .compositingGroup()
                    )

                // Reticle Corner Brackets
                ReticleBrackets(
                    size: reticleSize,
                    cornerLength: 32,
                    strokeWidth: 4,
                    color: .neonOrange
                )
                .position(x: width / 2, y: height / 2)

                // Monospace Instructions
                VStack(spacing: 4) {
                    Text("ALIGN QR TICKET")
                        .font(.system(size: 13, weight: .bold, design: .monospaced))
                        .foregroundColor(.neonOrange)
                    Text("VisionKit zero-latency mesh enrollment")
                        .font(.system(size: 11, weight: .regular))
                        .foregroundColor(.textSecondary)
                }
                .position(x: width / 2, y: (height / 2) + (reticleSize / 2) + 40)
            }
        }
        .ignoresSafeArea()
    }

    // MARK: - Header Controls

    private var headerControls: some View {
        HStack {
            Button(action: {
                dismiss()
            }) {
                ZStack {
                    Circle()
                        .fill(Color.surfaceElevated.opacity(0.85))
                        .frame(width: 40, height: 40)
                        .overlay(Circle().stroke(Color.cardBorder, lineWidth: 1))
                    Image(systemName: "xmark")
                        .font(.system(size: 14, weight: .bold))
                        .foregroundColor(.textPrimary)
                }
            }

            Spacer()

            Text("SCAN TICKET")
                .font(.system(size: 15, weight: .bold, design: .monospaced))
                .foregroundColor(.textPrimary)

            Spacer()

            Button(action: toggleTorch) {
                ZStack {
                    Circle()
                        .fill(isTorchOn ? Color.neonOrange.opacity(0.2) : Color.surfaceElevated.opacity(0.85))
                        .frame(width: 40, height: 40)
                        .overlay(Circle().stroke(isTorchOn ? Color.neonOrange : Color.cardBorder, lineWidth: 1))
                    Image(systemName: isTorchOn ? "flashlight.on.fill" : "flashlight.off.fill")
                        .font(.system(size: 15))
                        .foregroundColor(isTorchOn ? .neonOrange : .textSecondary)
                }
            }
        }
    }

    // MARK: - Bottom Controls

    private var bottomControls: some View {
        HStack(spacing: 16) {
            PhotosPicker(selection: $selectedPhotoItem, matching: .images) {
                HStack(spacing: 8) {
                    Image(systemName: "photo")
                        .font(.system(size: 15))
                    Text("Photo Library")
                        .font(.system(size: 13, weight: .semibold))
                }
                .foregroundColor(.textPrimary)
                .frame(maxWidth: .infinity)
                .padding(.vertical, 14)
                .background(Color.surfaceCard.opacity(0.95))
                .cornerRadius(12)
                .overlay(RoundedRectangle(cornerRadius: 12).stroke(Color.cardBorder, lineWidth: 1))
            }

            Button(action: {
                pasteFromClipboard()
            }) {
                HStack(spacing: 8) {
                    Image(systemName: "doc.on.clipboard")
                        .font(.system(size: 15))
                    Text("Paste Ticket")
                        .font(.system(size: 13, weight: .semibold))
                }
                .foregroundColor(.neonOrange)
                .frame(maxWidth: .infinity)
                .padding(.vertical, 14)
                .background(Color.surfaceCard.opacity(0.95))
                .cornerRadius(12)
                .overlay(RoundedRectangle(cornerRadius: 12).stroke(Color.neonOrange.opacity(0.6), lineWidth: 1))
            }
        }
    }

    // MARK: - Confirmation Card

    private func confirmationCard(_ ticket: ParsedTicket) -> some View {
        VStack(spacing: 20) {
            VStack(spacing: 6) {
                ZStack {
                    Circle()
                        .fill(Color.neonOrange.opacity(0.15))
                        .frame(width: 56, height: 56)
                    Image(systemName: "qrcode")
                        .font(.system(size: 26))
                        .foregroundColor(.neonOrange)
                }

                Text("CONFIRM ENROLLMENT")
                    .font(.system(size: 16, weight: .bold, design: .monospaced))
                    .foregroundColor(.textPrimary)

                Text("Verify mesh network ticket details")
                    .font(.system(size: 12))
                    .foregroundColor(.textSecondary)
            }

            VStack(spacing: 10) {
                detailRow(label: "NETWORK NAME", value: ticket.name)
                detailRow(label: "NETWORK ID", value: ticket.networkId)
                detailRow(label: "ROUTE MODE", value: ticket.routeMode)
                if !ticket.endpoint.isEmpty {
                    detailRow(label: "ENDPOINT", value: ticket.endpoint)
                }
                detailRow(label: "OVERLAY IP", value: ticket.overlayIp)
            }
            .padding(14)
            .background(Color.surfaceElevated)
            .cornerRadius(10)
            .overlay(RoundedRectangle(cornerRadius: 10).stroke(Color.cardBorder, lineWidth: 1))

            HStack(spacing: 12) {
                Button(action: {
                    pendingTicket = nil
                    showEnrollConfirmation = false
                }) {
                    Text("Cancel")
                        .font(.system(size: 14, weight: .semibold))
                        .foregroundColor(.textSecondary)
                        .frame(maxWidth: .infinity)
                        .padding(.vertical, 14)
                        .background(Color.surfaceElevated)
                        .cornerRadius(10)
                        .overlay(RoundedRectangle(cornerRadius: 10).stroke(Color.cardBorder, lineWidth: 1))
                }

                Button(action: {
                    enrollAndDismiss(ticket)
                }) {
                    Text("Enroll & Connect")
                        .font(.system(size: 14, weight: .bold))
                        .foregroundColor(.black)
                        .frame(maxWidth: .infinity)
                        .padding(.vertical, 14)
                        .background(Color.neonOrange)
                        .cornerRadius(10)
                }
            }
        }
        .padding(20)
        .background(Color.surfaceCard)
        .cornerRadius(18)
        .overlay(RoundedRectangle(cornerRadius: 18).stroke(Color.neonOrange, lineWidth: 1.5))
    }

    private func detailRow(label: String, value: String) -> some View {
        HStack {
            Text(label)
                .font(.system(size: 10, weight: .bold, design: .monospaced))
                .foregroundColor(.textSecondary)
            Spacer()
            Text(value)
                .font(.system(size: 12, weight: .semibold, design: .monospaced))
                .foregroundColor(.textPrimary)
                .multilineTextAlignment(.trailing)
        }
    }

    // MARK: - Manual Paste Sheet

    private var manualPasteSheet: some View {
        ZStack {
            Color.surfaceElevated.ignoresSafeArea()

            VStack(alignment: .leading, spacing: 18) {
                Text("MANUAL TICKET INPUT")
                    .font(.system(size: 16, weight: .bold, design: .monospaced))
                    .foregroundColor(.textPrimary)

                Text("Paste yip://ticket URL, base64 token, or JSON payload:")
                    .font(.system(size: 12))
                    .foregroundColor(.textSecondary)

                TextEditor(text: $manualInputText)
                    .font(.system(size: 12, design: .monospaced))
                    .foregroundColor(.textPrimary)
                    .scrollContentBackground(.hidden)
                    .background(Color.surfaceCard)
                    .frame(height: 140)
                    .cornerRadius(8)
                    .overlay(RoundedRectangle(cornerRadius: 8).stroke(Color.cardBorder, lineWidth: 1))

                HStack(spacing: 12) {
                    Button(action: {
                        showManualPasteSheet = false
                    }) {
                        Text("Cancel")
                            .font(.system(size: 14, weight: .semibold))
                            .foregroundColor(.textSecondary)
                            .frame(maxWidth: .infinity)
                            .padding(.vertical, 12)
                            .background(Color.surfaceCard)
                            .cornerRadius(8)
                    }

                    Button(action: {
                        showManualPasteSheet = false
                        handleScannedPayload(manualInputText)
                    }) {
                        Text("Parse Ticket")
                            .font(.system(size: 14, weight: .bold))
                            .foregroundColor(.black)
                            .frame(maxWidth: .infinity)
                            .padding(.vertical, 12)
                            .background(Color.neonOrange)
                            .cornerRadius(8)
                    }
                    .disabled(manualInputText.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty)
                }

                Spacer()
            }
            .padding(20)
        }
        .presentationDetents([.medium])
    }

    // MARK: - Error Banner

    private func errorBanner(_ message: String) -> some View {
        HStack(spacing: 10) {
            Image(systemName: "exclamationmark.triangle.fill")
                .foregroundColor(.disconnectedRed)
            Text(message)
                .font(.system(size: 12, weight: .medium))
                .foregroundColor(.textPrimary)
            Spacer()
            Button(action: {
                errorMessage = nil
            }) {
                Image(systemName: "xmark")
                    .font(.system(size: 11, weight: .bold))
                    .foregroundColor(.textSecondary)
            }
        }
        .padding(12)
        .background(Color.surfaceElevated)
        .cornerRadius(8)
        .overlay(RoundedRectangle(cornerRadius: 8).stroke(Color.disconnectedRed.opacity(0.8), lineWidth: 1))
    }

    // MARK: - Actions

    private func handleScannedPayload(_ payload: String) {
        let trimmed = payload.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !trimmed.isEmpty else { return }

        // Tactile Haptic Feedback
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
            self.showEnrollConfirmation = true
        case .failure(let err):
            self.errorMessage = err.localizedDescription
        }
    }

    private func enrollAndDismiss(_ ticket: ParsedTicket) {
        vpn.enrollProfile(
            name: ticket.name,
            networkId: ticket.networkId,
            overlayIp: ticket.overlayIp,
            endpoint: ticket.endpoint
        )
        dismiss()
    }

    private func pasteFromClipboard() {
        #if canImport(UIKit)
        if let clipboardString = UIPasteboard.general.string, !clipboardString.isEmpty {
            handleScannedPayload(clipboardString)
        } else {
            manualInputText = ""
            showManualPasteSheet = true
        }
        #else
        manualInputText = ""
        showManualPasteSheet = true
        #endif
    }

    private func decodeImageQr(_ image: UIImage) {
        guard let ciImage = CIImage(image: image) else {
            errorMessage = "Failed to process photo"
            return
        }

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

    private func toggleTorch() {
        guard let device = AVCaptureDevice.default(for: .video), device.hasTorch else { return }
        do {
            try device.lockForConfiguration()
            device.torchMode = (device.torchMode == .on) ? .off : .on
            isTorchOn = device.torchMode == .on
            device.unlockForConfiguration()
        } catch {
            // Torch toggle failed; ignore
        }
    }
}

// MARK: - Reticle Corner Brackets Shape

public struct ReticleBrackets: View {
    public let size: CGFloat
    public let cornerLength: CGFloat
    public let strokeWidth: CGFloat
    public let color: Color

    public init(size: CGFloat, cornerLength: CGFloat = 32, strokeWidth: CGFloat = 4, color: Color = .neonOrange) {
        self.size = size
        self.cornerLength = cornerLength
        self.strokeWidth = strokeWidth
        self.color = color
    }

    public var body: some View {
        Path { path in
            let r: CGFloat = 10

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

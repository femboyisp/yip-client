import SwiftUI
import AVFoundation

#if canImport(UIKit)
import UIKit

public struct AVCaptureView: UIViewControllerRepresentable {
    public let onScan: (String) -> Void
    public let onError: ((String) -> Void)?

    public init(
        onScan: @escaping (String) -> Void,
        onError: ((String) -> Void)? = nil
    ) {
        self.onScan = onScan
        self.onError = onError
    }

    public func makeCoordinator() -> Coordinator {
        Coordinator(onScan: onScan, onError: onError)
    }

    public func makeUIViewController(context: Context) -> AVCaptureViewController {
        let vc = AVCaptureViewController()
        vc.coordinator = context.coordinator
        return vc
    }

    public func updateUIViewController(_ uiViewController: AVCaptureViewController, context: Context) {}

    public static func dismantleUIViewController(_ uiViewController: AVCaptureViewController, coordinator: Coordinator) {
        uiViewController.stopCaptureSession()
    }

    public final class Coordinator: NSObject, AVCaptureMetadataOutputObjectsDelegate {
        let onScan: (String) -> Void
        let onError: ((String) -> Void)?
        private var hasScanned = false

        public init(onScan: @escaping (String) -> Void, onError: ((String) -> Void)?) {
            self.onScan = onScan
            self.onError = onError
        }

        public func metadataOutput(
            _ output: AVCaptureMetadataOutput,
            didOutput metadataObjects: [AVMetadataObject],
            from connection: AVCaptureConnection
        ) {
            guard !hasScanned else { return }
            for object in metadataObjects {
                if let readable = object as? AVMetadataMachineReadableCodeObject,
                   readable.type == .qr,
                   let stringVal = readable.stringValue,
                   !stringVal.isEmpty {
                    hasScanned = true
                    DispatchQueue.main.async {
                        self.onScan(stringVal)
                    }
                    break
                }
            }
        }

        public func reset() {
            hasScanned = false
        }
    }
}

public final class AVCaptureViewController: UIViewController {
    var coordinator: AVCaptureView.Coordinator?

    private let captureSession = AVCaptureSession()
    private var previewLayer: AVCaptureVideoPreviewLayer?
    private let sessionQueue = DispatchQueue(label: "gay.vx.yip.captureQueue")

    public override func viewDidLoad() {
        super.viewDidLoad()
        view.backgroundColor = .black
        checkCameraPermissionsAndConfigure()
    }

    public override func viewDidLayoutSubviews() {
        super.viewDidLayoutSubviews()
        previewLayer?.frame = view.bounds
    }

    public override func viewWillAppear(_ animated: Bool) {
        super.viewWillAppear(animated)
        startCaptureSession()
    }

    public override func viewWillDisappear(_ animated: Bool) {
        super.viewWillDisappear(animated)
        stopCaptureSession()
    }

    private func notifyError(_ message: String) {
        DispatchQueue.main.async { [weak self] in
            self?.coordinator?.onError?(message)
        }
    }

    private func checkCameraPermissionsAndConfigure() {
        switch AVCaptureDevice.authorizationStatus(for: .video) {
        case .authorized:
            setupCaptureSession()
        case .notDetermined:
            AVCaptureDevice.requestAccess(for: .video) { [weak self] granted in
                if granted {
                    self?.setupCaptureSession()
                } else {
                    self?.notifyError("Camera access denied by user")
                }
            }
        case .denied, .restricted:
            notifyError("Camera access restricted or denied")
        @unknown default:
            notifyError("Unknown camera authorization status")
        }
    }

    private func setupCaptureSession() {
        sessionQueue.async { [weak self] in
            guard let self = self else { return }

            self.captureSession.beginConfiguration()
            self.captureSession.sessionPreset = .high

            guard let videoDevice = AVCaptureDevice.default(.builtInWideAngleCamera, for: .video, position: .back)
                    ?? AVCaptureDevice.default(for: .video) else {
                self.captureSession.commitConfiguration()
                self.notifyError("No video capture device found")
                return
            }

            do {
                let videoInput = try AVCaptureDeviceInput(device: videoDevice)
                if self.captureSession.canAddInput(videoInput) {
                    self.captureSession.addInput(videoInput)
                } else {
                    self.captureSession.commitConfiguration()
                    self.notifyError("Cannot add video input to session")
                    return
                }
            } catch {
                self.captureSession.commitConfiguration()
                self.notifyError("Unable to create device input: \(error.localizedDescription)")
                return
            }

            let metadataOutput = AVCaptureMetadataOutput()
            if self.captureSession.canAddOutput(metadataOutput) {
                self.captureSession.addOutput(metadataOutput)
                metadataOutput.setMetadataObjectsDelegate(self.coordinator, queue: DispatchQueue.main)
                if metadataOutput.availableMetadataObjectTypes.contains(.qr) {
                    metadataOutput.metadataObjectTypes = [.qr]
                }
            } else {
                self.captureSession.commitConfiguration()
                self.notifyError("Cannot add metadata output to session")
                return
            }

            self.captureSession.commitConfiguration()

            DispatchQueue.main.async {
                let layer = AVCaptureVideoPreviewLayer(session: self.captureSession)
                layer.videoGravity = .resizeAspectFill
                layer.frame = self.view.bounds
                self.view.layer.addSublayer(layer)
                self.previewLayer = layer
                self.startCaptureSession()
            }
        }
    }

    func startCaptureSession() {
        sessionQueue.async { [weak self] in
            guard let self = self, !self.captureSession.isRunning else { return }
            self.captureSession.startRunning()
        }
    }

    func stopCaptureSession() {
        sessionQueue.async { [weak self] in
            guard let self = self, self.captureSession.isRunning else { return }
            self.captureSession.stopRunning()
        }
    }
}
#endif

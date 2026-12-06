import SwiftUI
#if os(iOS) && canImport(VisionKit)
import VisionKit

@available(iOS 16.0, *)
public struct DataScannerView: UIViewControllerRepresentable {
    public let onScan: (String) -> Void
    public let onError: ((Error) -> Void)?

    public init(
        onScan: @escaping (String) -> Void,
        onError: ((Error) -> Void)? = nil
    ) {
        self.onScan = onScan
        self.onError = onError
    }

    public static var isScannerAvailable: Bool {
        DataScannerViewController.isSupported && DataScannerViewController.isAvailable
    }

    public func makeCoordinator() -> Coordinator {
        Coordinator(onScan: onScan, onError: onError)
    }

    public func makeUIViewController(context: Context) -> DataScannerViewController {
        let scanner = DataScannerViewController(
            recognizedDataTypes: [.barcode(symbologies: [.qr])],
            qualityLevel: .balanced,
            recognizesMultipleItems: false,
            isHighFrameRateTrackingEnabled: false,
            isHighlightingEnabled: true
        )
        scanner.delegate = context.coordinator
        context.coordinator.scanner = scanner

        do {
            try scanner.startScanning()
        } catch {
            onError?(error)
        }
        return scanner
    }

    public func updateUIViewController(_ uiViewController: DataScannerViewController, context: Context) {
        // Continuous scanning active; no updates required
    }

    public static func dismantleUIViewController(_ uiViewController: DataScannerViewController, coordinator: Coordinator) {
        uiViewController.stopScanning()
    }

    public final class Coordinator: NSObject, DataScannerViewControllerDelegate {
        private let onScan: (String) -> Void
        private let onError: ((Error) -> Void)?
        weak var scanner: DataScannerViewController?
        private var hasScanned = false

        public init(onScan: @escaping (String) -> Void, onError: ((Error) -> Void)?) {
            self.onScan = onScan
            self.onError = onError
        }

        public func dataScanner(
            _ dataScanner: DataScannerViewController,
            didAdd addedItems: [RecognizedItem],
            allItems: [RecognizedItem]
        ) {
            guard !hasScanned else { return }
            for item in addedItems {
                if case .barcode(let barcode) = item,
                   let stringVal = barcode.payloadStringValue,
                   !stringVal.isEmpty {
                    hasScanned = true
                    DispatchQueue.main.async {
                        self.onScan(stringVal)
                    }
                    break
                }
            }
        }

        public func dataScanner(
            _ dataScanner: DataScannerViewController,
            becameUnavailableWithError error: DataScannerViewController.ScanningUnavailable
        ) {
            DispatchQueue.main.async {
                self.onError?(error)
            }
        }
    }
}
#endif

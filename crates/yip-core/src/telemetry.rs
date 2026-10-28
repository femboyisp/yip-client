use serde::{Deserialize, Serialize};

/// Normalized telemetry snapshot with rolling sparkline history.
#[derive(Debug, Serialize, Deserialize, Clone, PartialEq, Default)]
pub struct TelemetrySnapshot {
    pub down_mbps: f64,
    pub up_mbps: f64,
    pub fec_recovery_rate: f64,
    pub avg_rtt_ms: f64,
    pub sparkline_samples: Vec<u8>, // Scaled 0..100
}

/// In-memory rolling telemetry engine maintaining throughput history for sparkline UI rendering.
#[derive(Debug, Clone)]
pub struct TelemetryEngine {
    samples: Vec<u8>,
    max_samples: usize,
}

impl TelemetryEngine {
    /// Create a new telemetry engine that retains up to `max_samples` history points.
    pub fn new(max_samples: usize) -> Self {
        Self {
            samples: Vec::with_capacity(max_samples),
            max_samples,
        }
    }

    /// Maximum capacity of sparkline samples retained.
    pub fn max_samples(&self) -> usize {
        self.max_samples
    }

    /// Read-only slice of collected sparkline samples.
    pub fn samples(&self) -> &[u8] {
        &self.samples
    }

    /// Record a throughput observation scaled against `max_expected_mbps` into 0..100 range.
    pub fn record_sample(&mut self, current_mbps: f64, max_expected_mbps: f64) {
        if self.max_samples == 0 {
            return;
        }
        let ratio =
            if max_expected_mbps > 0.0 && !current_mbps.is_nan() && !max_expected_mbps.is_nan() {
                (current_mbps / max_expected_mbps).clamp(0.0, 1.0)
            } else {
                0.0
            };
        let normalized = (ratio * 100.0) as u8;
        if self.samples.len() >= self.max_samples {
            self.samples.remove(0);
        }
        self.samples.push(normalized);
    }

    /// Produce an immutable snapshot of current telemetry state with 100% FEC recovery rate default.
    pub fn snapshot(&self, down_mbps: f64, up_mbps: f64, avg_rtt_ms: f64) -> TelemetrySnapshot {
        self.snapshot_with_fec(down_mbps, up_mbps, 100.0, avg_rtt_ms)
    }

    /// Produce an immutable snapshot of current telemetry state with custom FEC recovery rate.
    pub fn snapshot_with_fec(
        &self,
        down_mbps: f64,
        up_mbps: f64,
        fec_recovery_rate: f64,
        avg_rtt_ms: f64,
    ) -> TelemetrySnapshot {
        TelemetrySnapshot {
            down_mbps,
            up_mbps,
            fec_recovery_rate,
            avg_rtt_ms,
            sparkline_samples: self.samples.clone(),
        }
    }

    /// Clear all recorded sparkline samples.
    pub fn clear(&mut self) {
        self.samples.clear();
    }
}

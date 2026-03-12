use probe_common::TelemetryEvent;

/// Async IPC Channel Sender for Zkpulse telemetry
pub struct TelemetryStreamer {
    sender: tokio::sync::mpsc::Sender<TelemetryEvent>,
}

impl TelemetryStreamer {
    pub fn new(sender: tokio::sync::mpsc::Sender<TelemetryEvent>) -> Self {
        Self { sender }
    }

    pub async fn stream_event(&self, event: TelemetryEvent) -> Result<(), tokio::sync::mpsc::error::SendError<TelemetryEvent>> {
        self.sender.send(event).await
    }
}

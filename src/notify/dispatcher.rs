// SPDX-License-Identifier: Apache-2.0

use crate::{error::AppError, orchestrator::QuarantineNotification};
use async_trait::async_trait;
use std::sync::{
    Arc,
    atomic::{AtomicU64, Ordering},
};
use tokio::{
    sync::{mpsc, watch},
    task::JoinHandle,
};

/// Default bounded capacity for outbound notification events.
pub const DEFAULT_DISPATCHER_CAPACITY: usize = 256;

/// Asynchronous sink responsible for delivering formatted quarantine notifications.
#[async_trait]
pub trait NotificationSink: Send + Sync + 'static {
    /// Delivers a single notification event to the configured external destination.
    async fn deliver(&self, notification: &QuarantineNotification) -> Result<(), AppError>;
}

/// Non-blocking bounded channel handle passed to [`crate::orchestrator::QuarantineOrchestrator`].
#[derive(Debug, Clone)]
pub struct NotificationDispatcher {
    sender: mpsc::Sender<QuarantineNotification>,
    dropped_count: Arc<AtomicU64>,
}

impl NotificationDispatcher {
    /// Creates a bounded notification channel and spawns its background consumer task.
    #[must_use]
    pub fn spawn<S>(
        capacity: usize,
        sink: Arc<S>,
        shutdown: watch::Receiver<bool>,
    ) -> (Self, JoinHandle<()>)
    where
        S: NotificationSink,
    {
        let bounded = capacity.max(1);
        let (sender, receiver) = mpsc::channel(bounded);
        let dropped_count = Arc::new(AtomicU64::new(0));
        let handle = tokio::spawn(run_dispatcher_loop(receiver, sink, shutdown));
        (
            Self {
                sender,
                dropped_count,
            },
            handle,
        )
    }

    /// Returns the raw `mpsc::Sender` for direct injection into `QuarantineOrchestrator`.
    #[must_use]
    pub fn sender(&self) -> mpsc::Sender<QuarantineNotification> {
        self.sender.clone()
    }

    /// Enqueues a notification without awaiting network I/O; drops and logs if the queue is full.
    pub fn enqueue_non_blocking(&self, notification: QuarantineNotification) -> bool {
        match self.sender.try_send(notification) {
            Ok(()) => true,
            Err(mpsc::error::TrySendError::Full(dropped)) => {
                let total = self.dropped_count.fetch_add(1, Ordering::Relaxed) + 1;
                tracing::warn!(
                    incident_id = %dropped.incident_id,
                    dropped_total = total,
                    "outbound notification queue full; dropping event to protect remediation latency"
                );
                false
            }
            Err(mpsc::error::TrySendError::Closed(dropped)) => {
                tracing::warn!(
                    incident_id = %dropped.incident_id,
                    "outbound notification channel closed"
                );
                false
            }
        }
    }

    /// Returns the number of events dropped due to channel saturation.
    #[must_use]
    pub fn dropped_total(&self) -> u64 {
        self.dropped_count.load(Ordering::Relaxed)
    }
}

async fn run_dispatcher_loop<S: NotificationSink>(
    mut receiver: mpsc::Receiver<QuarantineNotification>,
    sink: Arc<S>,
    mut shutdown: watch::Receiver<bool>,
) {
    loop {
        tokio::select! {
            biased;
            _ = shutdown.changed() => {
                if *shutdown.borrow() {
                    drain_remaining(&mut receiver, sink.as_ref()).await;
                    break;
                }
            }
            maybe_event = receiver.recv() => {
                match maybe_event {
                    Some(event) => dispatch_one(sink.as_ref(), &event).await,
                    None => break,
                }
            }
        }
    }
}

async fn drain_remaining<S: NotificationSink>(
    receiver: &mut mpsc::Receiver<QuarantineNotification>,
    sink: &S,
) {
    while let Ok(event) = receiver.try_recv() {
        dispatch_one(sink, &event).await;
    }
}

async fn dispatch_one<S: NotificationSink>(sink: &S, event: &QuarantineNotification) {
    if let Err(err) = sink.deliver(event).await {
        tracing::warn!(
            incident_id = %event.incident_id,
            event_type = %event.event_type,
            error = %err,
            "failed to deliver outbound quarantine notification"
        );
    }
}

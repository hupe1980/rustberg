//! A CloudEvent on every table change, so a maintenance daemon reacts instead of
//! polling.
//!
//! One `POST` per change to a configured URL, in CloudEvents 1.0 structured mode
//! (`application/cloudevents+json`), shaped like Lakekeeper's: `type` is the
//! operation (`createTable`, `updateTable`, `registerTable`, `dropTable`,
//! `renameTable`, and `accessRequested` for a table's owners), and the table is in the extension attributes `namespace`
//! (levels joined by U+001F) and `name`, with `tabular-type` = `table`. A
//! consumer that already reads Lakekeeper's events reads these.
//!
//! **At most once, never in the way.** Events queue in memory and a background
//! task delivers them; a full queue or a failed post drops the event and counts
//! it. A commit never waits on, or fails because of, a notification — a daemon
//! that also runs on a clock loses a cycle's latency, not a table.

use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};

use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use tokio::sync::mpsc;
use tokio_util::sync::CancellationToken;
use tokio_util::task::TaskTracker;

/// How many undelivered events are held before new ones are dropped.
const QUEUE_DEPTH: usize = 4096;

/// `[events]`: where change notifications go.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct EventsConfig {
    /// The URL each event is posted to, e.g. a maintenance daemon's
    /// `http://bergman:9090/events?catalog=lake`.
    pub url: String,
    /// Environment variable holding a token sent as `Authorization: Bearer`.
    #[serde(default)]
    pub token_env: Option<String>,
    /// The CloudEvents `source`. Defaults to `rustberg`.
    #[serde(default = "default_source")]
    pub source: String,
}

fn default_source() -> String {
    "rustberg".to_string()
}

/// Sends table-change events. Cheap to clone.
#[derive(Debug, Clone)]
pub struct Events {
    tx: mpsc::Sender<Value>,
    source: Arc<str>,
    dropped: Arc<AtomicU64>,
    delivery: Option<Delivery>,
}

/// The delivery task, and how it is told to finish.
#[derive(Debug, Clone)]
struct Delivery {
    closing: CancellationToken,
    task: TaskTracker,
}

/// How long closing waits for queued events to be delivered.
const CLOSE_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(5);

impl Events {
    /// Starts the delivery task and returns the sender.
    ///
    /// # Errors
    ///
    /// When `token_env` names a variable that is unset or empty: a configured
    /// token that silently is not sent would make every event a `401`.
    pub fn spawn(config: &EventsConfig) -> Result<Self, String> {
        let token = match &config.token_env {
            Some(var) => match std::env::var(var) {
                Ok(token) if !token.trim().is_empty() => Some(token),
                _ => return Err(format!("[events] token_env names ${var}, which is not set")),
            },
            None => None,
        };
        let (mut events, rx) = Self::channel(&config.source);
        let client = reqwest::Client::builder()
            .timeout(std::time::Duration::from_secs(5))
            .build()
            .map_err(|e| e.to_string())?;
        let delivery = Delivery {
            closing: CancellationToken::new(),
            task: TaskTracker::new(),
        };
        delivery.task.spawn(deliver(
            rx,
            client,
            config.url.clone(),
            token,
            events.dropped.clone(),
            delivery.closing.clone(),
        ));
        delivery.task.close();
        events.delivery = Some(delivery);
        Ok(events)
    }

    /// Delivers what is queued, for up to five seconds, and stops. Later events
    /// are dropped. Closing twice is not an error.
    pub async fn close(&self) {
        let Some(delivery) = &self.delivery else {
            return;
        };
        delivery.closing.cancel();
        if tokio::time::timeout(CLOSE_TIMEOUT, delivery.task.wait())
            .await
            .is_err()
        {
            tracing::warn!("table events were still undelivered at shutdown and are lost");
        }
    }

    /// A sender and the queue it feeds, with no delivery task: for tests and
    /// hosts that deliver themselves.
    pub fn channel(source: &str) -> (Self, mpsc::Receiver<Value>) {
        let (tx, rx) = mpsc::channel(QUEUE_DEPTH);
        let events = Self {
            tx,
            source: source.into(),
            dropped: Arc::new(AtomicU64::new(0)),
            delivery: None,
        };
        (events, rx)
    }

    /// Events dropped so far: queue full, or delivery failed.
    pub fn dropped(&self) -> u64 {
        self.dropped.load(Ordering::Relaxed)
    }

    /// Notes that a table changed. Never blocks, never fails.
    pub fn table_changed(&self, change: TableChange<'_>) {
        self.send(change.to_cloud_event(&self.source));
    }

    /// Tells a table's owners that access was requested (`accessRequested`),
    /// so a notifier can reach them. Carries the grant id and purpose, never
    /// the requester's reason. Never blocks, never fails.
    pub fn access_requested(&self, table: TableChange<'_>, grant_id: &str, purpose: &str) {
        let mut event = TableChange {
            kind: "accessRequested",
            metadata_location: None,
            ..table
        }
        .to_cloud_event(&self.source);
        event["data"] = json!({ "grant-id": grant_id, "purpose": purpose });
        self.send(event);
    }

    fn send(&self, event: Value) {
        if self.tx.try_send(event).is_err() {
            self.dropped.fetch_add(1, Ordering::Relaxed);
            tracing::debug!("event queue full; event dropped");
        }
    }
}

/// One change to one table.
#[derive(Debug, Clone, Copy)]
pub struct TableChange<'a> {
    /// `createTable`, `updateTable`, `registerTable`, `dropTable` or `renameTable`.
    pub kind: &'static str,
    /// The tenant that owns the namespace.
    pub tenant: &'a str,
    /// Namespace levels, outermost first.
    pub namespace: &'a [String],
    /// The table's name (after a rename, the new one).
    pub name: &'a str,
    /// The metadata file now current; absent after a drop.
    pub metadata_location: Option<&'a str>,
}

impl TableChange<'_> {
    fn to_cloud_event(self, source: &str) -> Value {
        json!({
            "specversion": "1.0",
            "id": uuid::Uuid::now_v7().to_string(),
            "source": source,
            "type": self.kind,
            "time": chrono::Utc::now().to_rfc3339(),
            "datacontenttype": "application/json",
            "tenant": self.tenant,
            "namespace": self.namespace.join("\u{1f}"),
            "name": self.name,
            "tabular-type": "table",
            "data": { "metadata-location": self.metadata_location },
        })
    }
}

async fn deliver(
    mut rx: mpsc::Receiver<Value>,
    client: reqwest::Client,
    url: String,
    token: Option<String>,
    dropped: Arc<AtomicU64>,
    closing: CancellationToken,
) {
    loop {
        let event = tokio::select! {
            event = rx.recv() => event,
            () = closing.cancelled(), if !rx.is_closed() => {
                // Refuses new events; the ones already queued still come out.
                rx.close();
                continue;
            }
        };
        let Some(event) = event else { return };
        let mut request = client
            .post(&url)
            .header("content-type", "application/cloudevents+json")
            .json(&event);
        if let Some(token) = &token {
            request = request.bearer_auth(token);
        }
        match request.send().await {
            Ok(response) if response.status().is_success() => {}
            Ok(response) => {
                dropped.fetch_add(1, Ordering::Relaxed);
                tracing::warn!(status = %response.status(), "table event refused by its receiver");
            }
            Err(e) => {
                dropped.fetch_add(1, Ordering::Relaxed);
                tracing::warn!(error = %e, "table event could not be delivered");
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The shape a Lakekeeper-reading consumer already parses: operation as
    /// `type`, table in `namespace` (U+001F-joined) and `name`.
    #[test]
    fn an_event_reads_like_lakekeepers() {
        let (events, mut rx) = Events::channel("rustberg");
        events.table_changed(TableChange {
            kind: "updateTable",
            tenant: "acme",
            namespace: &["sales".to_string(), "eu".to_string()],
            name: "orders",
            metadata_location: Some("s3://w/sales/eu/orders/metadata/1.json"),
        });
        let event = rx.try_recv().unwrap();
        assert_eq!(event["specversion"], "1.0");
        assert_eq!(event["type"], "updateTable");
        assert_eq!(event["namespace"], "sales\u{1f}eu");
        assert_eq!(event["name"], "orders");
        assert_eq!(event["tabular-type"], "table");
        // Names and a location only: never table data, never the token.
        let mut keys: Vec<_> = event.as_object().unwrap().keys().cloned().collect();
        keys.sort();
        assert_eq!(
            keys,
            [
                "data",
                "datacontenttype",
                "id",
                "name",
                "namespace",
                "source",
                "specversion",
                "tabular-type",
                "tenant",
                "time",
                "type"
            ]
        );
        assert_eq!(event["data"].as_object().unwrap().len(), 1);
    }

    /// A notifier learns that someone asked and for what, never why: the
    /// reason is for the owners, who read it where access is decided.
    #[test]
    fn an_access_request_names_the_grant_and_not_the_reason() {
        let (events, mut rx) = Events::channel("rustberg");
        events.access_requested(
            TableChange {
                kind: "updateTable",
                tenant: "acme",
                namespace: &["crm".to_string()],
                name: "people",
                metadata_location: Some("s3://w/crm/people/metadata/1.json"),
            },
            "g-1",
            "model-training",
        );
        let event = rx.try_recv().unwrap();
        assert_eq!(event["type"], "accessRequested");
        assert_eq!(event["name"], "people");
        assert_eq!(
            event["data"],
            json!({ "grant-id": "g-1", "purpose": "model-training" })
        );
    }

    /// A full queue drops and counts; it never blocks the commit that sent it.
    #[test]
    fn a_full_queue_drops_rather_than_blocks() {
        let (events, _rx) = Events::channel("rustberg");
        for _ in 0..=QUEUE_DEPTH {
            events.table_changed(TableChange {
                kind: "updateTable",
                tenant: "acme",
                namespace: &[],
                name: "t",
                metadata_location: None,
            });
        }
        assert_eq!(events.dropped(), 1);
    }
}

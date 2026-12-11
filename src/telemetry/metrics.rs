// SPDX-License-Identifier: Apache-2.0

use std::{
    collections::BTreeMap,
    fmt::Write,
    sync::{Mutex, PoisonError},
};

const DURATION_BUCKETS: &[f64] = &[
    0.005, 0.01, 0.025, 0.05, 0.1, 0.25, 0.5, 1.0, 2.5, 5.0, 10.0,
];

#[derive(Debug, Default)]
struct HistogramState {
    bucket_counts: [u64; 11],
    sum: f64,
    count: u64,
}

#[derive(Debug, Default)]
struct MetricsInner {
    alerts_received: BTreeMap<(String, String), u64>,
    quarantine_actions: BTreeMap<(String, String, String), u64>,
    active_isolated_pods: BTreeMap<String, i64>,
    remediation_duration: HistogramState,
    k8s_api_errors: BTreeMap<String, u64>,
}

/// Thread-safe Prometheus/OpenMetrics collector for `kube-quarantine`.
#[derive(Debug, Default)]
pub struct MetricsRegistry {
    inner: Mutex<MetricsInner>,
}

impl MetricsRegistry {
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    pub fn record_alert_received(&self, severity: &str, rule_id: &str) {
        let mut guard = self.inner.lock().unwrap_or_else(PoisonError::into_inner);
        let key = (severity.to_owned(), rule_id.to_owned());
        *guard.alerts_received.entry(key).or_insert(0) += 1;
    }

    pub fn record_quarantine_action(&self, namespace: &str, action: &str, outcome: &str) {
        let mut guard = self.inner.lock().unwrap_or_else(PoisonError::into_inner);
        let key = (namespace.to_owned(), action.to_owned(), outcome.to_owned());
        *guard.quarantine_actions.entry(key).or_insert(0) += 1;
    }

    pub fn inc_active_isolated_pods(&self, namespace: &str) {
        let mut guard = self.inner.lock().unwrap_or_else(PoisonError::into_inner);
        *guard
            .active_isolated_pods
            .entry(namespace.to_owned())
            .or_insert(0) += 1;
    }

    pub fn dec_active_isolated_pods(&self, namespace: &str) {
        let mut guard = self.inner.lock().unwrap_or_else(PoisonError::into_inner);
        let entry = guard
            .active_isolated_pods
            .entry(namespace.to_owned())
            .or_insert(0);
        *entry = (*entry - 1).max(0);
    }

    pub fn observe_remediation_duration_seconds(&self, seconds: f64) {
        let mut guard = self.inner.lock().unwrap_or_else(PoisonError::into_inner);
        let clamped = if seconds.is_finite() && seconds >= 0.0 {
            seconds
        } else {
            0.0
        };
        for (idx, bound) in DURATION_BUCKETS.iter().enumerate() {
            if clamped <= *bound {
                guard.remediation_duration.bucket_counts[idx] += 1;
            }
        }
        guard.remediation_duration.sum += clamped;
        guard.remediation_duration.count += 1;
    }

    pub fn record_k8s_api_error(&self, operation: &str) {
        let mut guard = self.inner.lock().unwrap_or_else(PoisonError::into_inner);
        *guard
            .k8s_api_errors
            .entry(operation.to_owned())
            .or_insert(0) += 1;
    }

    /// Renders all metrics in Prometheus text exposition format (`0.0.4`).
    #[must_use]
    pub fn render_prometheus(&self) -> String {
        let guard = self.inner.lock().unwrap_or_else(PoisonError::into_inner);
        let mut out = String::with_capacity(2048);

        render_alerts(&mut out, &guard.alerts_received);
        render_actions(&mut out, &guard.quarantine_actions);
        render_active_pods(&mut out, &guard.active_isolated_pods);
        render_histogram(&mut out, &guard.remediation_duration);
        render_k8s_errors(&mut out, &guard.k8s_api_errors);

        out
    }
}

fn render_alerts(out: &mut String, map: &BTreeMap<(String, String), u64>) {
    let _ = writeln!(
        out,
        "# HELP kq_alerts_received_total Total Wazuh alerts received by severity and rule ID."
    );
    let _ = writeln!(out, "# TYPE kq_alerts_received_total counter");
    for ((severity, rule_id), val) in map {
        let _ = writeln!(
            out,
            "kq_alerts_received_total{{severity=\"{}\",rule_id=\"{}\"}} {val}",
            escape_label(severity),
            escape_label(rule_id)
        );
    }
}

fn render_actions(out: &mut String, map: &BTreeMap<(String, String, String), u64>) {
    let _ = writeln!(
        out,
        "# HELP kq_quarantine_actions_total Total remediation actions executed by namespace, action, and outcome."
    );
    let _ = writeln!(out, "# TYPE kq_quarantine_actions_total counter");
    for ((ns, action, outcome), val) in map {
        let _ = writeln!(
            out,
            "kq_quarantine_actions_total{{namespace=\"{}\",action=\"{}\",outcome=\"{}\"}} {val}",
            escape_label(ns),
            escape_label(action),
            escape_label(outcome)
        );
    }
}

fn render_active_pods(out: &mut String, map: &BTreeMap<String, i64>) {
    let _ = writeln!(
        out,
        "# HELP kq_active_isolated_pods Current number of actively quarantined pods per namespace."
    );
    let _ = writeln!(out, "# TYPE kq_active_isolated_pods gauge");
    for (ns, val) in map {
        let _ = writeln!(
            out,
            "kq_active_isolated_pods{{namespace=\"{}\"}} {val}",
            escape_label(ns)
        );
    }
}

fn render_histogram(out: &mut String, hist: &HistogramState) {
    let _ = writeln!(
        out,
        "# HELP kq_remediation_duration_seconds End-to-end latency from alert ingestion to remediation completion."
    );
    let _ = writeln!(out, "# TYPE kq_remediation_duration_seconds histogram");
    for (idx, bound) in DURATION_BUCKETS.iter().enumerate() {
        let count = hist.bucket_counts[idx];
        let _ = writeln!(
            out,
            "kq_remediation_duration_seconds_bucket{{le=\"{bound}\"}} {count}"
        );
    }
    let _ = writeln!(
        out,
        "kq_remediation_duration_seconds_bucket{{le=\"+Inf\"}} {}",
        hist.count
    );
    let _ = writeln!(out, "kq_remediation_duration_seconds_sum {}", hist.sum);
    let _ = writeln!(out, "kq_remediation_duration_seconds_count {}", hist.count);
}

fn render_k8s_errors(out: &mut String, map: &BTreeMap<String, u64>) {
    let _ = writeln!(
        out,
        "# HELP kq_k8s_api_errors_total Total Kubernetes API errors encountered by operation."
    );
    let _ = writeln!(out, "# TYPE kq_k8s_api_errors_total counter");
    for (op, val) in map {
        let _ = writeln!(
            out,
            "kq_k8s_api_errors_total{{operation=\"{}\"}} {val}",
            escape_label(op)
        );
    }
}

fn escape_label(raw: &str) -> String {
    raw.replace('\\', "\\\\")
        .replace('"', "\\\"")
        .replace('\n', "\\n")
}

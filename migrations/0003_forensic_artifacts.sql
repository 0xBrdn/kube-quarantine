-- SPDX-License-Identifier: Apache-2.0

CREATE TABLE IF NOT EXISTS forensic_snapshots (
    id TEXT PRIMARY KEY NOT NULL,
    incident_id TEXT NOT NULL REFERENCES incidents (id) ON DELETE CASCADE,
    captured_at INTEGER NOT NULL,
    container_logs_json TEXT NOT NULL,
    pod_status_json TEXT NOT NULL,
    recent_events_json TEXT NOT NULL,
    sha256_digest TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_forensic_snapshots_incident_id ON forensic_snapshots (incident_id);

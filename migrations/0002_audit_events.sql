-- SPDX-License-Identifier: Apache-2.0

CREATE TABLE IF NOT EXISTS incident_audit_log (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    incident_id TEXT NOT NULL REFERENCES incidents (id) ON DELETE CASCADE,
    event_type TEXT NOT NULL,
    actor TEXT NOT NULL,
    detail TEXT NOT NULL,
    occurred_at INTEGER NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_audit_log_incident_id ON incident_audit_log (incident_id, occurred_at);

-- SPDX-License-Identifier: Apache-2.0

CREATE TABLE IF NOT EXISTS incident_audit_log (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    incident_id TEXT NOT NULL REFERENCES incidents (id) ON DELETE CASCADE,
    timestamp INTEGER NOT NULL,
    actor TEXT NOT NULL,
    event TEXT NOT NULL,
    detail TEXT
);

CREATE INDEX IF NOT EXISTS idx_audit_log_incident_id ON incident_audit_log (incident_id, timestamp);

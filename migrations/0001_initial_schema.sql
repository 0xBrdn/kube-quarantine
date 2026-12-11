-- SPDX-License-Identifier: Apache-2.0

CREATE TABLE IF NOT EXISTS incidents (
    id TEXT PRIMARY KEY NOT NULL,
    dedup_key TEXT NOT NULL,
    status TEXT NOT NULL CHECK (status IN ('pending', 'isolated', 'failed', 'released', 'expired')),
    severity TEXT NOT NULL CHECK (severity IN ('low', 'medium', 'high', 'critical')),
    rule_id TEXT NOT NULL,
    rule_description TEXT NOT NULL,
    agent_id TEXT NOT NULL,
    agent_name TEXT NOT NULL,
    namespace TEXT NOT NULL,
    pod_name TEXT NOT NULL,
    pod_uid TEXT,
    action TEXT NOT NULL,
    matched_rule TEXT,
    network_policy_name TEXT,
    occurrence_count INTEGER NOT NULL DEFAULT 1,
    failure_reason TEXT,
    release_reason TEXT,
    released_by TEXT,
    created_at INTEGER NOT NULL,
    updated_at INTEGER NOT NULL,
    expires_at INTEGER
);

CREATE INDEX IF NOT EXISTS idx_incidents_status ON incidents (status);
CREATE INDEX IF NOT EXISTS idx_incidents_namespace ON incidents (namespace);
CREATE INDEX IF NOT EXISTS idx_incidents_pod_name ON incidents (namespace, pod_name);
CREATE INDEX IF NOT EXISTS idx_incidents_dedup_key ON incidents (dedup_key, status);
CREATE INDEX IF NOT EXISTS idx_incidents_expires_at ON incidents (status, expires_at);

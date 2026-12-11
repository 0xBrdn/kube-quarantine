# API Reference

> Complete specification of the `kube-quarantine` REST API: every endpoint, every field, every
> error, with copy-paste `curl` examples.

**Base URL:** `http://<service>:8080` &nbsp;·&nbsp; **Prefix:** `/api/v1` &nbsp;·&nbsp; **Format:** JSON (UTF-8)

---

## Table of contents

1. [Quick start](#1-quick-start)
2. [Conventions](#2-conventions)
3. [Authentication](#3-authentication)
4. [Endpoint summary](#4-endpoint-summary)
5. [Alerts](#5-alerts)
6. [Incidents](#6-incidents)
7. [Policies](#7-policies)
8. [Health and metrics](#8-health-and-metrics)
9. [Errors (RFC 7807)](#9-errors-rfc-7807)
10. [Data model](#10-data-model)
11. [Limits](#11-limits)
12. [Client examples](#12-client-examples)

---

## 1. Quick start

```bash
export KQ_URL=http://localhost:8080
export KQ_API_TOKEN=...        # operator Bearer token
export KQ_HMAC_SECRET=...      # Wazuh HMAC secret

# Is it up, and can it reach the cluster and its database?
curl -s $KQ_URL/readyz

# List active incidents
curl -s -H "Authorization: Bearer $KQ_API_TOKEN" "$KQ_URL/api/v1/incidents?status=isolated" | jq

# Release one
curl -s -X POST -H "Authorization: Bearer $KQ_API_TOKEN" -H 'Content-Type: application/json' \
  -d '{"operator":"jdoe","reason":"false positive confirmed"}' \
  $KQ_URL/api/v1/incidents/<ID>/release | jq
```

---

## 2. Conventions

| Topic | Convention |
|---|---|
| **Content type** | Requests and responses are `application/json`. Errors are `application/problem+json`. |
| **Identifiers** | Incident ids are **UUIDv7** strings (time-ordered). |
| **Timestamps** | RFC 3339 / ISO 8601 in UTC, e.g. `2026-12-11T19:01:41.482193Z`. |
| **Enums** | `snake_case` strings (`isolated`, `forensic_snapshot_and_isolate`, `critical`). |
| **Absent values** | Optional fields are returned as `null`. |
| **Pagination** | `limit` (default 50, max 200, min 1) and `offset` (default 0). |
| **Idempotency** | Alert ingestion is idempotent within the deduplication window (`202` on repeat). Releasing a closed incident returns `409`. |
| **Request tracing** | Send `X-Request-Id` on alert calls; it is recorded in structured logs. |
| **Versioning** | Path-versioned (`/api/v1`). Playbook schema is versioned separately (`quarantine.security/v1alpha1`). |

---

## 3. Authentication

| Endpoints | Scheme | Header |
|---|---|---|
| `POST /api/v1/alerts/wazuh` | HMAC-SHA256 of the **raw body** | `X-Wazuh-Signature: sha256=<hex>` |
| `/api/v1/incidents/**`, `/api/v1/policies/**` | Bearer token | `Authorization: Bearer <token>` |
| `/healthz`, `/readyz`, `/metrics` | none | n/a |

Computing the signature in bash:

```bash
SIG="sha256=$(openssl dgst -sha256 -hmac "$KQ_HMAC_SECRET" -hex < alert.json | awk '{print $NF}')"
```

Sign the **exact** bytes you transmit, and send them unmodified (`curl --data-binary`, never `-d`).
Details and rationale: [security-model.md](security-model.md#4-hmac-sha256-alert-signatures).

---

## 4. Endpoint summary

| Method | Path | Auth | Purpose | Success |
|---|---|---|---|---|
| `POST` | `/api/v1/alerts/wazuh` | HMAC | Ingest a Wazuh alert and remediate | `201` / `202` |
| `GET` | `/api/v1/incidents` | Bearer | List incidents (filter, paginate) | `200` |
| `GET` | `/api/v1/incidents/{id}` | Bearer | Incident detail, audit trail, forensic snapshots | `200` |
| `POST` | `/api/v1/incidents/{id}/release` | Bearer | Lift a quarantine manually | `200` |
| `GET` | `/api/v1/policies` | Bearer | Show the active playbook | `200` |
| `POST` | `/api/v1/policies/validate` | Bearer | Validate playbook YAML (no side effects) | `200` |
| `GET` | `/healthz` | none | Liveness | `200` |
| `GET` | `/readyz` | none | Readiness (SQLite + Kubernetes API) | `200` / `503` |
| `GET` | `/metrics` | none | Prometheus metrics | `200` |

---

## 5. Alerts

### `POST /api/v1/alerts/wazuh`

Ingests one Wazuh alert. The service verifies the signature, identifies the target pod, deduplicates,
evaluates the playbook and executes the resulting action, all synchronously, so the response tells
you what happened.

#### Request headers

| Header | Required | Description |
|---|---|---|
| `X-Wazuh-Signature` | yes | `sha256=<64 hex>` HMAC-SHA256 of the raw body (prefix case-insensitive) |
| `Content-Type` | recommended | `application/json` |
| `X-Request-Id` | recommended | Correlation id, logged server-side |
| `Authorization` | no | Sent by the official integrator; not required on this route |

#### Request body

The standard Wazuh alert JSON (`alert_format: json`). Only a few fields are required; the more
Kubernetes context the alert carries, the more reliably the pod is identified
([wazuh-setup.md §9](wazuh-setup.md#9-making-wazuh-alerts-point-at-the-right-pod)).

| Field | Required | Notes |
|---|---|---|
| `rule.id` | yes | string or number |
| `rule.level` | yes | 0-16 |
| `rule.description`, `rule.groups`, `rule.mitre.id` | no | used by playbook matching |
| `agent.id`, `agent.name` | yes | `agent.ip` optional |
| `timestamp` | no | defaults to arrival time; also used for the dedup bucket |
| `id` | no | Wazuh alert id; synthesised if absent |
| `data.kubernetes.{pod_name,namespace_name,pod_ip}` | no | best targeting signal |
| `data.srcip`, `data.dstip`, `data.cgroup`, `syscheck.path` | no | fallback targeting signals |

```json
{
  "id": "1796990200.20899",
  "timestamp": "2026-12-11T19:01:40.000+0000",
  "rule": {
    "id": "100140",
    "level": 14,
    "description": "Interactive reverse shell spawned inside container via /dev/tcp",
    "groups": ["syscheck", "attack", "container"],
    "mitre": { "id": ["T1059.004"] }
  },
  "agent": { "id": "014", "name": "checkout-api-7f9d8c-x1y2z", "ip": "10.244.1.15" },
  "data": {
    "dstip": "198.51.100.99",
    "kubernetes": { "namespace_name": "demo-workload", "pod_name": "checkout-api-7f9d8c-x1y2z" }
  }
}
```

#### Example

```bash
curl -sS -X POST "$KQ_URL/api/v1/alerts/wazuh" \
  -H "Content-Type: application/json" \
  -H "X-Wazuh-Signature: $SIG" \
  -H "X-Request-Id: $(uuidgen)" \
  --data-binary @alert.json
```

#### Responses

**`201 Created`**: new incident created and remediated.

```json
{
  "incident_id": "0193a5c2-7e1b-7c3a-9d41-5f0b2a6e8c11",
  "status": "isolated",
  "action": "forensic_snapshot_and_isolate",
  "deduplicated": false,
  "occurrence_count": 1,
  "policy_name": "critical-reverse-shell-forensic-isolation",
  "network_policy_name": "kq-isolate-0193a5c2-7e1b-7c3a-9d41-5f0b2a6e8c11",
  "forensic_captured": true
}
```

**`202 Accepted`**: the alert matched an active incident and was attached (no new Kubernetes work).

```json
{
  "incident_id": "0193a5c2-7e1b-7c3a-9d41-5f0b2a6e8c11",
  "status": "isolated",
  "action": "forensic_snapshot_and_isolate",
  "deduplicated": true,
  "occurrence_count": 2,
  "policy_name": "critical-reverse-shell-forensic-isolation",
  "network_policy_name": "kq-isolate-0193a5c2-7e1b-7c3a-9d41-5f0b2a6e8c11",
  "forensic_captured": false
}
```

| Field | Type | Description |
|---|---|---|
| `incident_id` | uuid | Created or matched incident |
| `status` | enum | `isolated`, or `pending` for `audit_only` outcomes |
| `action` | enum | The **effective** action after guards (may differ from the rule's action) |
| `deduplicated` | bool | `true` when attached to an existing incident |
| `occurrence_count` | int | Alerts attached so far (≥ 1) |
| `policy_name` | string | Matched rule name, or `default-audit-only` when no rule matched |
| `network_policy_name` | string \| null | Quarantine policy, `null` if none was applied |
| `forensic_captured` | bool | `true` only on the response that captured a bundle |

A dry-run, protected-namespace, exempt or circuit-breaker outcome returns `201` with
`"action": "audit_only"`, `"status": "pending"` and `"network_policy_name": null`. The incident's
`policy_name` is the rule that matched, and its `action` is the effective (downgraded) action.

#### Errors

| Status | `type` suffix | Cause |
|---|---|---|
| `400` | `bad-request` | Malformed JSON, missing `rule`/`agent`, invalid timestamp, invalid identifier in the alert |
| `401` | `unauthorized` | Missing, malformed or wrong signature |
| `404` | `target-pod-not-found` | No active, non-hostNetwork pod matched any extracted candidate |
| `409` | `remediation-conflict` | Several pods matched a candidate (refusing to guess), or eviction deemed unsafe |
| `408` | n/a | Request exceeded the 30 s timeout |
| `413` | n/a | Body larger than 1 MiB |
| `500` | `storage-error` / `internal-error` | Database or internal failure |
| `502` | `kubernetes-upstream-error` | Kubernetes API failed after retries (incident is rolled back and recorded as `failed`) |

> A missing `X-Wazuh-Signature` header is reported as `401`, the same as a wrong signature.

---

## 6. Incidents

### `GET /api/v1/incidents`

Lists incidents with optional filters.

| Query param | Type | Description |
|---|---|---|
| `status` | `pending` \| `isolated` \| `failed` \| `released` \| `expired` | Filter by lifecycle status |
| `namespace` | string | Filter by pod namespace (validated as an RFC 1123 label) |
| `severity` | `low` \| `medium` \| `high` \| `critical` | Filter by severity |
| `limit` | int | 1-200, default 50 |
| `offset` | int | default 0 |

```bash
curl -s -H "Authorization: Bearer $KQ_API_TOKEN" \
  "$KQ_URL/api/v1/incidents?status=isolated&namespace=demo-workload&severity=critical&limit=20" | jq
```

**`200 OK`**

```json
{
  "items": [
    {
      "id": "0193a5c2-7e1b-7c3a-9d41-5f0b2a6e8c11",
      "dedup_key": "demo-workload:checkout-api-7f9d8c-x1y2z:demo-workload:checkout-api-7f9d8c-x1y2z:100140:5983301",
      "namespace": "demo-workload",
      "pod_name": "checkout-api-7f9d8c-x1y2z",
      "pod_uid": "5b6c1a0e-3f4d-4a8e-9a77-2d1c6f0e9b21",
      "rule_id": "100140",
      "severity": "critical",
      "action": "forensic_snapshot_and_isolate",
      "status": "isolated",
      "policy_name": "critical-reverse-shell-forensic-isolation",
      "network_policy_name": "kq-isolate-0193a5c2-7e1b-7c3a-9d41-5f0b2a6e8c11",
      "occurrence_count": 3,
      "created_at": "2026-12-11T19:01:41.482193Z",
      "updated_at": "2026-12-11T19:03:12.090417Z",
      "expires_at": "2026-12-11T23:01:41.482193Z",
      "release_reason": null,
      "failure_reason": null,
      "audit_trail": []
    }
  ],
  "total": 1,
  "limit": 20,
  "offset": 0
}
```

`total` is the count matching the filter (for pagination); `items` is the current page. The full
audit trail is returned by the detail endpoint.

Errors: `401` (token), `422` (invalid namespace). Invalid enum values for `status` or `severity`
are rejected by the framework with `400` before reaching the handler.

---

### `GET /api/v1/incidents/{id}`

Full incident record, its audit trail and any forensic snapshots.

```bash
curl -s -H "Authorization: Bearer $KQ_API_TOKEN" \
  "$KQ_URL/api/v1/incidents/0193a5c2-7e1b-7c3a-9d41-5f0b2a6e8c11" | jq
```

**`200 OK`**

```json
{
  "incident": { "id": "0193a5c2-7e1b-7c3a-9d41-5f0b2a6e8c11", "status": "isolated", "…": "…" },
  "audit_trail": [
    {
      "timestamp": "2026-12-11T19:01:41.482193Z",
      "actor": "system",
      "event": "incident_created",
      "detail": "matched policy 'critical-reverse-shell-forensic-isolation' with action 'forensic_snapshot_and_isolate'"
    },
    {
      "timestamp": "2026-12-11T19:01:42.016554Z",
      "actor": "system",
      "event": "pod_isolated",
      "detail": "applied NetworkPolicy 'kq-isolate-0193a5c2-7e1b-7c3a-9d41-5f0b2a6e8c11'"
    },
    {
      "timestamp": "2026-12-11T19:03:12.090417Z",
      "actor": "wazuh-webhook",
      "event": "alert_deduplicated",
      "detail": "rule 100140 (level 14) attached; occurrences=2"
    }
  ],
  "forensic_snapshots": [
    {
      "id": "snap-0193a5c2-7e30-7b11-8c0a-91d4e3f5a207",
      "incident_id": "0193a5c2-7e1b-7c3a-9d41-5f0b2a6e8c11",
      "bundle": {
        "captured_at": "2026-12-11T19:01:41.790221Z",
        "container_logs": [
          { "container_name": "api", "logs": "checkout-api serving traffic\n…", "truncated": false }
        ],
        "pod_status_json": "{\"phase\":\"Running\",…}",
        "recent_events_json": "[{…}]",
        "sha256_digest": "9f2c…e41b"
      }
    }
  ]
}
```

Audit `event` values:

| Event | Written when | Typical actor |
|---|---|---|
| `incident_created` | Incident first stored | `system` |
| `audit_only_recorded` | Effective action was `audit_only` | `policy-engine` |
| `pod_isolated` | NetworkPolicy and labels applied | `system` |
| `pod_evicted` | Controlled eviction completed | `orchestrator` |
| `alert_deduplicated` | Repeat alert attached | `system`, `wazuh-webhook` |
| `quarantine_released` | Manual release | operator name, or `reconciler` |
| `quarantine_expired` | TTL elapsed | `ttl_reaper` |
| `remediation_failed` | Enforcement failed and was rolled back | `system` |

Errors: `401`; `404 not-found` (unknown id); `422 domain-violation` (id is not a valid UUID).

---

### `POST /api/v1/incidents/{id}/release`

Lifts an active quarantine: deletes the `NetworkPolicy`, removes the pod's quarantine labels, stamps
`quarantine.security/released-by`, and moves the incident to `released`.

| Body field | Type | Required | Description |
|---|---|---|---|
| `operator` | string | yes, non-blank | Who is releasing (recorded in the audit trail) |
| `reason` | string | yes, non-blank | Why (recorded and returned as `release_reason`) |

```bash
curl -s -X POST "$KQ_URL/api/v1/incidents/0193a5c2-7e1b-7c3a-9d41-5f0b2a6e8c11/release" \
  -H "Authorization: Bearer $KQ_API_TOKEN" \
  -H "Content-Type: application/json" \
  -d '{"operator":"jdoe","reason":"Forensics complete; image rebuilt and redeployed"}' | jq
```

**`200 OK`**: the updated incident.

```json
{
  "id": "0193a5c2-7e1b-7c3a-9d41-5f0b2a6e8c11",
  "status": "released",
  "release_reason": "Forensics complete; image rebuilt and redeployed",
  "updated_at": "2026-12-11T20:12:09.337820Z",
  "…": "…"
}
```

| Status | `type` suffix | Cause |
|---|---|---|
| `401` | `unauthorized` | Missing or wrong token |
| `404` | `not-found` | Unknown incident |
| `409` | `domain-violation` | Incident already `released`, `expired` or `failed` |
| `422` | `domain-violation` | Invalid UUID, blank `operator`, or blank `reason` |
| `502` | `kubernetes-upstream-error` | Cleanup failed against the Kubernetes API (state is unchanged; retry) |

Release is safe to retry: removing an already-deleted policy or a pod that no longer exists is
treated as success.

---

## 7. Policies

### `GET /api/v1/policies`

Returns the playbook currently active in memory, including guard settings.

```bash
curl -s -H "Authorization: Bearer $KQ_API_TOKEN" "$KQ_URL/api/v1/policies" | jq
```

**`200 OK`**

```json
{
  "api_version": "quarantine.security/v1alpha1",
  "dry_run": false,
  "protected_namespaces": ["monitoring", "ingress-nginx"],
  "rule_count": 4,
  "playbook": {
    "api_version": "quarantine.security/v1alpha1",
    "guards": {
      "dry_run": false,
      "protected_namespaces": ["monitoring", "ingress-nginx"],
      "circuit_breaker_max_isolations": 10,
      "circuit_breaker_window_seconds": 300
    },
    "rules": [
      {
        "name": "critical-container-escape-or-rootkit",
        "description": "Isolate immediately, capture forensic bundle, and roll out clean pod replica on level 15 alerts",
        "priority": 200,
        "enabled": true,
        "match": { "min_level": 15, "rule_groups": ["attack", "rootkit", "docker"] },
        "action": { "type": "terminate_and_rollout", "ttl_seconds": 14400, "forensic_tail_lines": 1000 }
      }
    ]
  }
}
```

Rules are returned in **evaluation order** (priority descending). `protected_namespaces` lists the
configured ones; the built-in set (`kube-system`, `kube-public`, `kube-node-lease`, `wazuh`,
`cert-manager`) always applies in addition. `dry_run` reflects the playbook setting; the
service-level dry-run flag is separate.

---

### `POST /api/v1/policies/validate`

Parses and semantically validates a playbook **without applying it**. Safe to call from CI.

| Body field | Type | Description |
|---|---|---|
| `yaml` | string | The full playbook document as a string |

```bash
jq -Rs '{yaml: .}' policies/default-playbooks.yaml | \
  curl -s -X POST "$KQ_URL/api/v1/policies/validate" \
    -H "Authorization: Bearer $KQ_API_TOKEN" \
    -H "Content-Type: application/json" -d @- | jq
```

**`200 OK`**

```json
{
  "valid": true,
  "api_version": "quarantine.security/v1alpha1",
  "rule_count": 4,
  "rule_names": [
    "critical-container-escape-or-rootkit",
    "critical-reverse-shell-forensic-isolation",
    "high-severity-network-quarantine",
    "medium-severity-audit-observation"
  ]
}
```

**`422 Unprocessable Entity`**: invalid playbook.

```json
{
  "type": "https://kube-quarantine.io/problems/invalid-policy",
  "title": "Invalid Policy",
  "status": 422,
  "detail": "semantic validation failed for playbook: rule 'x': ttl_seconds (30) must be at least 60 seconds",
  "instance": "/api/v1/policies/validate"
}
```

The full list of validation rules is in [playbooks.md §7](playbooks.md#7-validation-rules).

---

## 8. Health and metrics

### `GET /healthz` (liveness)

Always `200` while the process is running. It does not check dependencies, so a dependency outage
never causes a restart loop.

```json
{ "status": "ok", "sqlite": "skipped", "kubernetes": "skipped" }
```

### `GET /readyz` (readiness)

Performs a real query against SQLite and a real list call against the Kubernetes API
(`NetworkPolicy` objects labelled `app.kubernetes.io/managed-by=kube-quarantine`), which also
validates the RBAC.

```json
{ "status": "ready", "sqlite": "ok", "kubernetes": "ok" }
```

`503` is returned as `application/problem+json` naming the failing dependency:

```json
{
  "type": "https://kube-quarantine.io/problems/dependency-unready",
  "title": "Service Unavailable",
  "status": 503,
  "detail": "Kubernetes API readiness check failed: …",
  "instance": "/readyz"
}
```

### `GET /metrics`

Prometheus text exposition format (`text/plain; version=0.0.4`).

| Metric | Type | Labels | Meaning |
|---|---|---|---|
| `kq_alerts_received_total` | counter | `severity`, `rule_id` | Alerts successfully processed |
| `kq_quarantine_actions_total` | counter | `namespace`, `action`, `outcome` | Actions by effective type; `outcome` is `applied` or `deduplicated` |
| `kq_active_isolated_pods` | gauge | `namespace` | Pods isolated through this process (see note) |
| `kq_remediation_duration_seconds` | histogram | `le` | End-to-end ingestion latency; buckets 5 ms … 10 s |
| `kq_k8s_api_errors_total` | counter | `operation` | Kubernetes API errors recorded by the service (currently the readiness probe) |

```text
kq_alerts_received_total{severity="critical",rule_id="100140"} 1
kq_quarantine_actions_total{namespace="demo-workload",action="forensic_snapshot_and_isolate",outcome="applied"} 1
kq_active_isolated_pods{namespace="demo-workload"} 1
kq_remediation_duration_seconds_bucket{le="0.5"} 1
kq_remediation_duration_seconds_count 1
```

> **Interpreting `kq_active_isolated_pods`.** The gauge is incremented when a pod is isolated and
> decremented on a manual release through the API. Quarantines closed by the TTL reaper or the
> reconciler do not decrement it yet, so for exact current state query
> `GET /api/v1/incidents?status=isolated` (the `total` field). Counters and the histogram are exact.
> The gauge resets when the process restarts.

Example alert rules:

```promql
# Latency SLO: 95% of remediations under 2.5 s
histogram_quantile(0.95, sum(rate(kq_remediation_duration_seconds_bucket[5m])) by (le)) > 2.5

# Sudden burst of actions (possible alert flood or forged traffic)
sum(rate(kq_quarantine_actions_total{outcome="applied"}[5m])) > 0.2
```

---

## 9. Errors (RFC 7807)

All handler errors use `application/problem+json`:

```json
{
  "type": "https://kube-quarantine.io/problems/<slug>",
  "title": "Short human-readable summary",
  "status": 409,
  "detail": "Specific explanation for this occurrence",
  "instance": "/api/v1/incidents/<id>/release"
}
```

`type` is a stable identifier you can branch on; `detail` is for humans and may change.

| `type` slug | HTTP | Meaning |
|---|---|---|
| `unauthorized` | 401 | Missing/invalid Bearer token or alert signature |
| `bad-request` | 400 | Malformed alert payload or request |
| `domain-violation` | 409 | Illegal state transition (e.g. releasing a closed incident) |
| `domain-violation` | 422 | Invalid identifier, blank `operator` or `reason` |
| `invalid-policy` | 422 | Playbook failed parsing or validation |
| `not-found` | 404 | Incident does not exist |
| `target-pod-not-found` | 404 | Alert could not be mapped to a running pod |
| `remediation-conflict` | 409 | Ambiguous pod match, or unsafe eviction |
| `kubernetes-upstream-error` | 502 | Kubernetes API failure after retries |
| `storage-error` | 500 | SQLite failure |
| `internal-error` | 500 | Unexpected internal failure |
| `dependency-unready` | 503 | `/readyz` dependency check failed |

Errors raised by the HTTP framework **before** a handler runs are not problem documents: an
undecodable JSON body on `release`, an invalid query enum, `413` for bodies over 1 MiB and `408` for
requests over 30 s. Treat any non-2xx response without `application/problem+json` as a client or
transport error.

### Status code matrix

| Code | Used for |
|---|---|
| `200` | Reads, release, validate, probes |
| `201` | Alert created a new incident |
| `202` | Alert attached to an existing incident |
| `400` | Bad payload / request |
| `401` | Authentication failure |
| `404` | Incident or target pod not found |
| `408` | Request timeout (30 s) |
| `409` | State or remediation conflict |
| `413` | Body over 1 MiB |
| `422` | Semantically invalid input |
| `500` | Storage / internal failure |
| `502` | Kubernetes API failure |
| `503` | Not ready |

---

## 10. Data model

### Incident

| Field | Type | Description |
|---|---|---|
| `id` | uuid | Incident id (UUIDv7) |
| `dedup_key` | string | `namespace:pod:namespace:target:rule_id:bucket`; used for deduplication |
| `namespace` | string | Pod namespace |
| `pod_name` | string | Pod name |
| `pod_uid` | string \| null | Pod UID the NetworkPolicy selects on |
| `rule_id` | string | Wazuh rule id that opened the incident |
| `severity` | enum | `low` \| `medium` \| `high` \| `critical` (raised, never lowered, by repeat alerts) |
| `action` | enum | Effective remediation action |
| `status` | enum | `pending` \| `isolated` \| `failed` \| `released` \| `expired` |
| `policy_name` | string | Matched playbook rule (`default-audit-only` if none) |
| `network_policy_name` | string \| null | `kq-isolate-<id>` while quarantined |
| `occurrence_count` | int | Alerts attached to this incident |
| `created_at`, `updated_at` | timestamp | Lifecycle timestamps |
| `expires_at` | timestamp \| null | TTL deadline, `null` means manual release only |
| `release_reason` | string \| null | Set on release |
| `failure_reason` | string \| null | Set when `failed` |
| `audit_trail` | array | Populated in the detail response |

### Severity mapping

| Wazuh level | `severity` |
|---|---|
| 0-6 | `low` |
| 7-10 | `medium` |
| 11-13 | `high` |
| 14-16 | `critical` |

### Status lifecycle

```text
pending ─▶ isolated ─▶ released | expired
   │           │
   └───────────┴──────▶ failed          (pending ─▶ released is also possible, e.g. audit_only)
```

Terminal states (`released`, `expired`, `failed`) accept no further transitions.

### Remediation actions

`audit_only` · `network_isolate` · `forensic_snapshot_and_isolate` · `terminate_and_rollout`.
Semantics: [playbooks.md §5](playbooks.md#5-actions).

### Kubernetes markers

| Object | Key | Value |
|---|---|---|
| Pod label | `quarantine.security/status` | `isolated` |
| Pod label | `quarantine.security/incident-id` | incident id |
| Pod label | `quarantine.security/pod-uid` | pod UID |
| Pod annotation | `quarantine.security/policy`, `…/isolated-at`, `…/released-by` | rule name, RFC 3339 time, operator |
| NetworkPolicy | name `kq-isolate-<incident-id>`, label `app.kubernetes.io/managed-by=kube-quarantine` | n/a |

---

## 11. Limits

| Limit | Value |
|---|---|
| Request body | 1 MiB |
| Request timeout | 30 s |
| Page size | 1-200 (default 50) |
| Log capture per container | 256 KiB (flag `truncated` when cut) |
| `forensic_tail_lines` | 1-10 000 per rule |
| Concurrent Kubernetes operations | `maxConcurrentK8sOps` (Helm default 8) |
| Kubernetes retry | 4 attempts, 100 ms → 2 s, jittered, transient errors only |
| Deduplication window | `dedupWindowSeconds` (default 300) |

---

## 12. Client examples

### Python

```python
import hashlib, hmac, json, uuid, requests

BASE, TOKEN, SECRET = "http://localhost:8080", "…", b"…"

def send_alert(alert: dict) -> requests.Response:
    body = json.dumps(alert).encode()           # sign exactly what you send
    sig = "sha256=" + hmac.new(SECRET, body, hashlib.sha256).hexdigest()
    return requests.post(
        f"{BASE}/api/v1/alerts/wazuh",
        data=body,                              # bytes, not json=
        headers={"Content-Type": "application/json",
                 "X-Wazuh-Signature": sig,
                 "X-Request-Id": str(uuid.uuid4())},
        timeout=10,
    )

def release(incident_id: str, operator: str, reason: str) -> dict:
    r = requests.post(
        f"{BASE}/api/v1/incidents/{incident_id}/release",
        headers={"Authorization": f"Bearer {TOKEN}"},
        json={"operator": operator, "reason": reason},
        timeout=30,
    )
    r.raise_for_status()
    return r.json()
```

### Triage one-liners

```bash
# Active quarantines, newest first by id (UUIDv7 is time-ordered)
curl -s -H "Authorization: Bearer $KQ_API_TOKEN" "$KQ_URL/api/v1/incidents?status=isolated&limit=200" \
  | jq -r '.items | sort_by(.id) | reverse[] | [.id,.namespace,.pod_name,.severity,.policy_name] | @tsv'

# Which rule fired most? (from metrics)
curl -s $KQ_URL/metrics | grep '^kq_alerts_received_total'

# Verify a forensic bundle hash is present before releasing
curl -s -H "Authorization: Bearer $KQ_API_TOKEN" "$KQ_URL/api/v1/incidents/$ID" \
  | jq '.forensic_snapshots[] | {id, captured_at: .bundle.captured_at, sha256: .bundle.sha256_digest}'

# Why was a pod NOT isolated? Read the audit trail
curl -s -H "Authorization: Bearer $KQ_API_TOKEN" "$KQ_URL/api/v1/incidents/$ID" | jq '.audit_trail'
```

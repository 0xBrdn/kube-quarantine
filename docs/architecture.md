# Architecture

> How `kube-quarantine` turns a Wazuh security alert into a contained, audited, reversible
> Kubernetes pod quarantine, and why it is built the way it is.

**Audience:** security engineers, SREs, reviewers.
**Reading time:** ~15 minutes. Sections 1-3 give the full picture; the rest is reference.

---

## Table of contents

1. [Overview](#1-overview)
2. [System context](#2-system-context)
3. [Alert processing pipeline](#3-alert-processing-pipeline)
4. [Module architecture](#4-module-architecture)
5. [Incident state machine](#5-incident-state-machine)
6. [Isolation mechanics](#6-isolation-mechanics)
7. [Concurrency model](#7-concurrency-model)
8. [State management and consistency](#8-state-management-and-consistency)
9. [Threat model](#9-threat-model)
10. [Failure modes](#10-failure-modes)
11. [Design decisions](#11-design-decisions)
12. [Known limitations](#12-known-limitations)

---

## 1. Overview

`kube-quarantine` is a single-binary Rust service that closes the gap between **detection**
(Wazuh) and **containment** (Kubernetes). When Wazuh raises a high-severity alert about a
workload, the service:

1. authenticates the alert (HMAC-SHA256),
2. identifies the pod it concerns,
3. decides *how hard* to react using declarative YAML playbooks,
4. contains the pod with a surgical `NetworkPolicy`, optionally preserving forensic evidence
   first and evicting the pod afterwards,
5. records every step in an append-only audit trail,
6. and lifts the quarantine automatically (TTL) or on operator request.

### Design goals

| Goal | How it is met |
|---|---|
| **Safe by default** | Anti-self-DoS guards downgrade or block actions; ambiguity aborts instead of guessing. |
| **Reversible** | Every containment is a labelled `NetworkPolicy` + pod labels that can be cleanly removed. |
| **Explainable** | The policy engine returns a typed decision (matched rule, proposed action, effective action, guard reasons). The incident persists the matched rule and the effective action; see §12 for what is not yet persisted. |
| **Idempotent** | Deterministic resource names + Server-Side Apply: replays and retries never duplicate state. |
| **Self-healing** | A reconciler repairs drift between SQLite and the live cluster. |
| **Least privilege** | No `Secrets` access, no `pods/delete`, evictions go through the PDB-aware `Eviction` API. |

### Non-goals

- Detection. Wazuh owns detection; this service only reacts.
- Node-level or host-level containment. Only pod network isolation and controlled eviction.
- Replacing a service mesh or a full SOAR platform.

---

## 2. System context

```text
                       ┌───────────────────────────────────────────────┐
                       │                 Kubernetes cluster            │
                       │                                               │
 ┌───────────────┐     │   ┌─────────────────────────────────────┐     │
 │ Wazuh agents  │     │   │         kube-quarantine pod         │     │
 │ (DaemonSet /  │─────┼──▶│                                     │     │
 │  hosts)       │     │   │  ┌──────────┐   ┌────────────────┐  │     │
 └──────┬────────┘     │   │  │ axum API │──▶│  Orchestrator  │  │     │
        │ events       │   │  └────▲─────┘   └───┬────────┬───┘  │     │
        ▼              │   │       │             │        │      │     │
 ┌───────────────┐     │   │  HMAC │    ┌────────▼──┐  ┌──▼───┐  │     │
 │ Wazuh Manager │     │   │  /    │    │ SQLite    │  │ kube │  │     │
 │  rules ≥ L7   │─────┼───┼───────┘    │ (WAL, PVC)│  │ -rs  │  │     │
 │  integrator   │ POST│   │            └───────────┘  └──┬───┘  │     │
 └───────────────┘     │   │  ┌────────────────────┐      │      │     │
                       │   │  │ TTL reaper         │      │      │     │
 ┌───────────────┐     │   │  │ Reconciler         │      │      │     │
 │ SOC operator  │─────┼───┼─▶│ (background tasks) │      │      │     │
 │ curl / tooling│Bearer   │  └────────────────────┘      │      │     │
 └───────────────┘     │   └──────────────────────────────┼──────┘     │
                       │                                  │            │
 ┌───────────────┐     │                                  ▼            │
 │  Prometheus   │─────┼─ GET /metrics        ┌──────────────────────┐ │
 └───────────────┘     │                      │  Kubernetes API      │ │
                       │                      │  pods · events · log │ │
                       │                      │  networkpolicies     │ │
                       │                      │  pods/eviction       │ │
                       │                      └──────────────────────┘ │
                       └───────────────────────────────────────────────┘
```

**Trust boundaries.** There are exactly three inbound paths, each with its own credential:

| Path | Caller | Credential |
|---|---|---|
| `POST /api/v1/alerts/wazuh` | Wazuh Manager integrator | HMAC-SHA256 signature over the raw body |
| `/api/v1/incidents*`, `/api/v1/policies*` | SOC operator / tooling | Bearer token |
| `/healthz`, `/readyz`, `/metrics` | kubelet, Prometheus | none (cluster-internal) |

---

## 3. Alert processing pipeline

This is the hot path, implemented in `QuarantineOrchestrator::ingest_wazuh_alert`.

```text
 POST /api/v1/alerts/wazuh
          │
          ▼
 ┌─────────────────────┐  fail   ┌──────────────────────────┐
 │ 1. Verify HMAC      │────────▶│ 401  application/problem │
 │    (constant time)  │         └──────────────────────────┘
 └─────────┬───────────┘
           ▼
 ┌─────────────────────┐  fail   ┌──────────────────────────┐
 │ 2. Parse + normalise│────────▶│ 400  invalid payload     │
 │    → SecurityAlert  │         └──────────────────────────┘
 └─────────┬───────────┘
           ▼
 ┌─────────────────────┐
 │ 3. Acquire K8s      │  bounded concurrency (Semaphore)
 │    semaphore permit │
 └─────────┬───────────┘
           ▼
 ┌─────────────────────┐  none / ambiguous  ┌─────────────────────┐
 │ 4. Extract target   │───────────────────▶│ 404 / 409           │
 │    candidates, then │                    └─────────────────────┘
 │    resolve to ONE   │
 │    active Pod       │
 └─────────┬───────────┘
           ▼
 ┌─────────────────────┐  hit   ┌─────────────────────────────────┐
 │ 5. Dedup lookup     │───────▶│ attach occurrence to incident   │──▶ 202
 │    (active incident)│        │ (count++, severity = max, audit)│
 └─────────┬───────────┘        └─────────────────────────────────┘
           │ miss
           ▼
 ┌─────────────────────┐
 │ 6. Policy decision  │  first matching rule (priority desc)
 │    + guard chain    │  → proposed action → effective action
 └─────────┬───────────┘
           ▼
 ┌─────────────────────┐
 │ 7. Persist incident │  status = pending, audit "incident_created"
 │    (SQLite tx)      │
 └─────────┬───────────┘
           ▼
 ┌───────────────────────────────────────────────────────────────┐
 │ 8. Execute effective action                                   │
 │                                                               │
 │   audit_only ............ record audit entry only             │
 │   network_isolate ....... NetworkPolicy + labels              │
 │   forensic_snapshot_and_isolate                               │
 │        └─ capture bundle ─▶ store ─▶ NetworkPolicy + labels   │
 │   terminate_and_rollout                                       │
 │        └─ capture ─▶ isolate ─▶ PDB-aware eviction            │
 └─────────┬───────────────────────────────────────┬─────────────┘
           │ success                               │ any error
           ▼                                       ▼
 ┌─────────────────────┐              ┌─────────────────────────────┐
 │ 9. status=isolated  │              │ ROLLBACK: remove policy,    │
 │    notify, 201      │              │ clear labels, status=failed │
 └─────────────────────┘              │ (reason persisted), 4xx/5xx │
                                      └─────────────────────────────┘
```

### Step details

**1. Authentication.** The signature header accepts `sha256=<hex>` (prefix is case-insensitive;
a bare 64-char hex digest is also accepted). Verification checks the primary secret and, during
rotation, the secondary one, using constant-time comparison. See
[security-model.md](security-model.md).

**2. Normalisation.** The Wazuh JSON is parsed into a canonical `SecurityAlert`: rule id/level/
groups/MITRE ids, agent identity, source/destination endpoints and any container context. Wazuh
levels map to four severity tiers:

| Wazuh level | Severity |
|---|---|
| 0-6 | `low` |
| 7-10 | `medium` |
| 11-13 | `high` |
| 14+ | `critical` |

**4. Target resolution.** Candidates are produced in a fixed order and tried until one resolves
to a pod. Resolution only considers pods that are **active** (not `Succeeded`/`Failed`/terminating)
and **not on the host network**, because a `NetworkPolicy` cannot isolate `hostNetwork` pods.

| Order | Strategy | Source in the Wazuh payload |
|---|---|---|
| 1 | `kubernetes_metadata` | `data.kubernetes.{pod_name,namespace_name,pod_ip}` |
| 2 | `container_id` | container id, or a 32+ hex segment found in `data.cgroup` / `syscheck.path` |
| 3 | `agent_hostname` | `agent.name` if it looks like a pod name (node-like names are excluded) |
| 4 | `pod_cidr_ip` | `agent.ip`, `data.srcip`, `data.dstip` when inside the configured pod CIDRs |

If a candidate matches **more than one** pod, resolution fails with `409 Conflict`. The service
never picks one at random: isolating the wrong pod is worse than not isolating.

**5. Deduplication.** The key is `namespace:pod:namespace:target:rule_id:time_bucket`, where
`time_bucket = observed_at / dedup_window` (default 300 s). An alert whose key matches an
**active** incident is attached to it instead of triggering new Kubernetes work. This makes
alert storms cheap and retries safe.

**6. Decision.** See [playbooks.md](playbooks.md) for rule matching and the guard chain.

---

## 4. Module architecture

Strict layering: transport knows nothing about Kubernetes, the domain knows nothing about I/O.

```text
┌────────────────────────────────────────────────────────────────────────┐
│ api/            HTTP transport (axum): routes, auth middleware,        │
│                 RFC 7807 problem mapping, AppState                     │
├────────────────────────────────────────────────────────────────────────┤
│ orchestrator    Use-case layer: ingest, release, expire, rollback      │
├──────────────┬──────────────┬───────────────────┬──────────────────────┤
│ policy/      │ wazuh/       │ k8s/              │ store/               │
│  schema      │  parser      │  client (trait)   │  repository (trait)  │
│  loader      │  extractor   │  resolver         │  sqlite (sqlx, WAL)  │
│  guards      │  signature   │  isolator         │  models              │
│  engine      │              │  labels           │                      │
│              │              │  forensics        │                      │
│              │              │  evictor          │                      │
├──────────────┴──────────────┴───────────────────┴──────────────────────┤
│ domain/         Pure types: IDs (newtypes), SecurityAlert, Incident    │
│                 + state machine, RemediationAction. No I/O.            │
├────────────────────────────────────────────────────────────────────────┤
│ worker/ (ttl_reaper, reconciler)   notify/ (dispatcher, webhook)       │
│ telemetry/ (tracing, Prometheus)   config / cli / error                │
└────────────────────────────────────────────────────────────────────────┘
```

### Dependency inversion

The orchestrator is generic over two traits:

```rust
QuarantineOrchestrator<R: IncidentRepository, K: K8sClient>
```

- `K8sClient` has a production implementation (`KubeRsClient`, with retries) and a complete
  in-memory implementation (`tests/common/mock_k8s.rs`).
- `IncidentRepository` has a SQLite implementation and can be swapped without touching business
  logic.

This is why the full ingestion → isolation → release lifecycle is unit-testable in milliseconds,
without a cluster, while a separate suite (`e2e_kind_test.rs`) runs the same lifecycle against a
real KinD cluster in CI.

### Type-driven safety

Identifiers are newtypes validated at construction: `PodName` and `NamespaceName` enforce
RFC 1123 labels, `RuleId` and `AgentId` are length-bounded, `IncidentId` is a UUIDv7 (time
ordered). A namespace cannot be passed where a pod name is expected, and invalid names are
rejected at the boundary rather than deep inside Kubernetes calls.

The crate sets `unsafe_code = "forbid"` and denies `unwrap`, `expect`, `panic`, `todo` and
`dbg!` through Clippy, so every failure path is an explicit `Result`.

---

## 5. Incident state machine

```text
                      ┌───────────────┐
         create ─────▶│    pending    │
                      └───┬───────┬───┘
         isolation OK     │       │   isolation / eviction error
      (policy + labels)   │       │   (after rollback)
                          ▼       ▼
                   ┌──────────┐  ┌──────────┐
                   │ isolated │  │  failed  │ (terminal)
                   └─┬──────┬─┘  └──────────┘
                     │      │          ▲
   operator release  │      │ TTL      │ eviction rejected after isolation
   ┌─────────────────┘      └───┐      │ (rollback, then failed)
   ▼                            ▼      │
┌──────────┐             ┌──────────┐  │
│ released │ (terminal)  │ expired  │ (terminal)
└──────────┘             └──────────┘
   ▲
   └── also reachable from `pending` (e.g. audit_only incidents closed by an operator,
       or by the reconciler when the pod no longer exists)
```

| Transition | Trigger | Actor in audit trail |
|---|---|---|
| `pending → isolated` | NetworkPolicy and labels applied | `system` |
| `pending/isolated → failed` | Kubernetes enforcement failed irrecoverably | `system` |
| `pending/isolated → released` | `POST …/release`, or reconciler found the pod gone | operator name / `reconciler` |
| `isolated → expired` | `expires_at` elapsed | `ttl_reaper` |
| `active → active` (self) | Deduplicated alert attached | `system` / `wazuh-webhook` |

**Invariants enforced by the type itself** (not by callers):

- Only `pending` and `isolated` are *active*; terminal states reject every further transition
  with `409 Conflict`.
- `release` requires a non-empty `operator` and `reason`.
- `expire` is only valid from `isolated`.
- Occurrence recording can raise severity but never lower it.
- Every transition appends an `AuditEntry { timestamp, actor, event, detail }`.

---

## 6. Isolation mechanics

### The quarantine NetworkPolicy

Named deterministically `kq-isolate-<incident_id>`, created in the pod's namespace:

```yaml
apiVersion: networking.k8s.io/v1
kind: NetworkPolicy
metadata:
  name: kq-isolate-0193a5c2-…
  labels:
    app.kubernetes.io/managed-by: kube-quarantine
    quarantine.security/incident-id: 0193a5c2-…
    quarantine.security/target-pod: checkout-api
spec:
  podSelector:
    matchLabels:
      quarantine.security/pod-uid: <pod UID>    # falls back to incident-id label
  policyTypes: [Ingress, Egress]
  ingress: []                                    # deny ALL inbound traffic
  egress:
    - to: [{namespaceSelector: {kubernetes.io/metadata.name: kube-system},
            podSelector: {k8s-app: kube-dns}}]
      ports: [UDP/53, TCP/53]                    # DNS only
    - to: [{ namespaceSelector | ipBlock }]      # optional: Wazuh / SIEM collector
      ports: [<collector port>]
    - to: [{ipBlock: <cidr>}]                    # optional: per-playbook allowed_egress
      ports: [<port>]
```

Design points:

- **Deny-all ingress, near-deny-all egress.** The pod keeps DNS and the security collector so
  Wazuh can still observe it. Everything else, including any reverse shell or exfiltration
  channel, is cut.
- **The selector is the pod UID, not the pod name.** If the pod is replaced (same name, new UID)
  the policy stops matching, so a fresh replacement is never accidentally quarantined.
- **The pod is not deleted.** Containment keeps the compromised process alive and inspectable,
  which preserves forensic value.

### Labels and annotations on the pod

Applied with a strategic merge patch after the policy:

| Key | Kind | Value |
|---|---|---|
| `quarantine.security/status` | label | `isolated` |
| `quarantine.security/incident-id` | label | incident UUID |
| `quarantine.security/pod-uid` | label | pod UID (what the policy selects on) |
| `quarantine.security/policy` | annotation | matched playbook rule name |
| `quarantine.security/isolated-at` | annotation | RFC 3339 timestamp |
| `quarantine.security/released-by` | annotation | operator (set on release) |

Release sets the three labels to `null` (removal) and stamps `released-by`. Cleanup is idempotent:
deleting a policy that is already gone (`404`) is treated as success, and a pod that no longer
exists is a no-op.

### Forensic bundle

For `forensic_snapshot_and_isolate` and `terminate_and_rollout`, evidence is captured **before**
the network is cut:

- last `forensic_tail_lines` lines of every container's logs (capped at 256 KiB per container,
  with a `truncated` flag; a failing container is recorded inline as `<log_unavailable: …>` so
  partial evidence is never lost),
- the pod `status` JSON,
- recent Kubernetes events for the pod,
- a **SHA-256 digest** over timestamp, logs, status and events, so later tampering with a stored
  snapshot is detectable.

The bundle is persisted in SQLite (`forensic_snapshots`) and returned by
`GET /api/v1/incidents/{id}`.

### Controlled eviction

`terminate_and_rollout` evicts only if **all** hold: the pod has a controller owner of kind
`ReplicaSet`, `Deployment`, `StatefulSet` or `DaemonSet`, **and** at least one sibling pod of the
same owner is `Ready`. The eviction goes through the `pods/eviction` subresource, so
`PodDisruptionBudget`s are honoured. A pod with no such controller is downgraded by the guard chain before
anything runs; a missing Ready sibling (`UnsafeEviction`) or a PDB refusal (API error) aborts instead of
causing an outage.

---

## 7. Concurrency model

100 % async on Tokio, no blocking calls on the runtime.

```text
                    ┌──────────────────────────── tokio multi-thread runtime ───┐
                    │                                                           │
 HTTP requests ────▶│  axum handlers ──▶ Orchestrator                           │
                    │                      │                                    │
                    │                      ├─ Semaphore (max_concurrent_k8s_ops)│
                    │                      │    └ bounds in-flight remediations │
                    │                      │                                    │
                    │                      ├─ IsolationCircuitBreaker           │
                    │                      │    └ Mutex<VecDeque<Timestamp>>    │
                    │                      │      sliding window, short lock    │
                    │                      │                                    │
                    │                      ├─ PlaybookStore                     │
                    │                      │    └ ArcSwap<PlaybookConfig>       │
                    │                      │      lock-free reads, atomic swap  │
                    │                      │                                    │
                    │                      ├─ SqlitePool (8 conns, WAL)         │
                    │                      │                                    │
                    │                      └─ mpsc::Sender (bounded, optional)  │
                    │                           └ notifications, try_send only  │
                    │                                                           │
 background tasks ─▶│  ttl_reaper   (interval, watch::Receiver shutdown)        │
                    │  reconciler   (interval, watch::Receiver shutdown)        │
                    └───────────────────────────────────────────────────────────┘
```

| Primitive | Purpose | Why this choice |
|---|---|---|
| `tokio::sync::Semaphore` | Cap concurrent Kubernetes operations (default 16, Helm 8) | Protects the API server and the service itself under alert storms; back-pressure instead of unbounded fan-out. |
| `arc_swap::ArcSwap` | Active playbook | Readers never block; a validated replacement is published atomically, an invalid one never replaces the old. |
| `std::sync::Mutex` (circuit breaker) | Sliding-window counter | Critical section is a few `VecDeque` operations and never held across `.await`. Poisoning is recovered, not propagated. |
| `mpsc` bounded + `try_send` | Outbound notifications | A slow webhook can never stall remediation; overflow is dropped and counted. |
| `watch` channel | Graceful shutdown | Workers finish their current sweep, the HTTP server drains, then the process exits. |

**Retries.** Every Kubernetes call goes through a bounded exponential backoff
(4 attempts, 100 ms base, 2 s cap, jittered) that retries only *transient* errors
(`408, 429, 500, 502, 503, 504` or network failures). `403`, `404`, `409`, `422` are never retried.

**HTTP hardening.** 1 MiB body limit, 30 s request timeout, request tracing on every route.

---

## 8. State management and consistency

There are two stores of truth that can diverge: **SQLite** (what we believe) and **the cluster**
(what is enforced). The design makes divergence rare and self-correcting.

### Write path

1. The incident is inserted (`pending`) **before** any cluster mutation, so there is always a
   record of intent.
2. Kubernetes objects are applied with **Server-Side Apply** under a fixed field manager
   (`kube-quarantine`) and deterministic names, so re-running the same step is a no-op.
3. The incident moves to `isolated` only after the policy **and** labels succeed.
4. Incident row + audit entry are written in **one SQLite transaction**.
5. On any error after step 1, the orchestrator rolls back (removes the policy, clears labels) and
   persists `failed` with the reason.

### Reconciler (every `reconcile_interval`, default 30 s)

Compares active `isolated` incidents with live `NetworkPolicy` objects labelled
`app.kubernetes.io/managed-by=kube-quarantine`:

| Observation | Repair |
|---|---|
| Incident isolated but its NetworkPolicy is missing (manual delete, controller bug) | Re-apply policy and labels (`drift_repaired`) |
| Target pod no longer exists | Delete policy, close incident as `released` by `reconciler` (`pods_gone_closed`) |
| Managed NetworkPolicy with no matching active incident | Delete it (`orphan_policies_deleted`) |

This closes the classic failure window "process crashed between the Kubernetes call and the
database write".

### TTL reaper (every `reaper_interval`, default 30 s)

Selects `isolated` incidents with `expires_at <= now`, removes policy and labels and transitions
them to `expired`. A failure on one incident is logged and counted; it never stops the sweep.

### Persistence schema

```text
incidents ──< incident_audit_log        (ON DELETE CASCADE, indexed by incident + time)
    └──────< forensic_snapshots         (ON DELETE CASCADE, SHA-256 digest column)
```

SQLite runs in **WAL** mode with foreign keys enabled; migrations are embedded and applied at
startup (`migrations/0001…0003`).

---

## 9. Threat model

Scope: the `kube-quarantine` service and the actions it takes. Methodology: STRIDE over each
trust boundary.

| # | Threat | Category | Mitigation |
|---|---|---|---|
| T1 | Attacker forges alerts to isolate healthy pods (targeted DoS) | Spoofing / DoS | HMAC-SHA256 over the raw body, constant-time compare, secret in a Kubernetes Secret, key rotation support. |
| T2 | Attacker triggers a mass quarantine of the whole cluster | DoS | Circuit breaker (default 10 isolations / 300 s) degrades to `audit_only`; concurrency semaphore; protected namespaces. |
| T3 | Alert aimed at control-plane or security tooling | DoS / Elevation | Built-in protected namespaces (`kube-system`, `kube-public`, `kube-node-lease`, `wazuh`, `cert-manager`) plus configurable ones; `quarantine.security/exempt=true` label. |
| T4 | Ambiguous alert isolates the wrong pod | Tampering | Resolution fails on multiple matches; never guesses. |
| T5 | Unauthorised operator releases a quarantine | Elevation | Bearer token on all operator routes, constant-time compare; operator identity and reason mandatory and audited. |
| T6 | Compromised service account abused cluster-wide | Elevation | ClusterRole limited to pods (get/list/watch/patch), logs/events (read), `pods/eviction` (create), networkpolicies. No Secrets, no `pods/delete`, no exec. |
| T7 | Tampering with stored forensic evidence | Tampering | SHA-256 digest per bundle; append-only audit log; DB private to the pod's PVC. |
| T8 | Secret leakage through logs or errors | Information disclosure | Secret-holding types (`HmacVerifier`, `BearerAuthConfig`, webhook config) print `[REDACTED]` in `Debug` output; secrets are never written to log statements. |
| T9 | Compromised pod escapes quarantine via DNS | Information disclosure | Residual risk (DNS is allowed). Mitigate with a DNS policy engine or egress DNS filtering. |
| T10 | Replay of a captured, valid signed alert | Spoofing | Partially mitigated by deduplication. No nonce/timestamp check yet (see §12). |
| T11 | Supply-chain compromise of the image | Tampering | Distroless non-root image, `cargo deny`, Trivy gate, Cosign keyless signature. |
| T12 | Quarantine silently lost (crash, manual delete) | Repudiation | Reconciler drift repair; audit trail in SQLite; Prometheus gauges. |

Full control details: [security-model.md](security-model.md).

---

## 10. Failure modes

| Failure | Behaviour | Operator signal |
|---|---|---|
| Kubernetes API 429/5xx | Retried with backoff; if exhausted → rollback, incident `failed`, HTTP `502` | `kq_k8s_api_errors_total` |
| Pod already deleted before remediation | `404 target-pod-not-found` | Wazuh integrator log |
| Pod matches several candidates | `409 remediation-conflict`, nothing changed | problem detail |
| `terminate_and_rollout` on a bare pod (no controller) | Guard downgrades to `forensic_snapshot_and_isolate` | incident `action` differs from the rule's configured action |
| `terminate_and_rollout` with no Ready sibling, or eviction refused by a PDB | Isolation is rolled back, incident `failed`; HTTP `409` (no sibling) or `502` (API/PDB refusal) | `failure_reason`, audit trail |
| Circuit breaker open | Effective action becomes `audit_only`, alert still recorded | incident `action=audit_only` while its rule normally isolates; `kq_quarantine_actions_total{action="audit_only"}` |
| SQLite unavailable | `/readyz` returns `503`; writes fail with `500 storage-error` | readiness probe |
| Process crash mid-remediation | Reconciler re-applies missing policy or closes stale incident on next pass | `drift_repaired` |
| Notification queue full | Event dropped, remediation unaffected | dispatcher drop counter |
| Invalid playbook on startup | Process refuses to start | exit code, log |

---

## 11. Design decisions

| Decision | Alternatives considered | Rationale |
|---|---|---|
| **NetworkPolicy isolation as the default containment** | Delete the pod; cordon the node; `kubectl exec` kill | Preserves the running process for forensics, is instantly reversible, and needs no node access. Deletion is opt-in and gated. |
| **Select by pod UID label** | Select by `app` labels or pod name | Isolates exactly one pod instance; a replacement pod is unaffected. |
| **Declarative YAML playbooks, first-match-wins by priority** | Hard-coded rules; OPA/Rego | Auditable by SOC analysts without Rust knowledge; deterministic and trivially explainable. Rego would add a runtime for little gain at this scale. |
| **Guards after matching, not inside rules** | Per-rule safety flags | Safety is a platform invariant that a playbook author must not be able to disable by mistake. |
| **SQLite (WAL) instead of Postgres** | Postgres, etcd, CRDs | Zero external dependency for a single-replica controller; transactional; trivially backed up. The `IncidentRepository` trait keeps the door open. |
| **Server-Side Apply + deterministic names** | Create-if-absent logic | Idempotency for free, and conflict-safe field ownership. |
| **Reconciler instead of purely event-driven** | Informers/watches only | Simple, robust, tolerant of missed events and restarts. |
| **Generic orchestrator over traits** | Concrete types | Enables an in-memory cluster for fast, deterministic tests. |
| **`ArcSwap` for playbooks** | `RwLock` | Reads (every alert) never contend with a reload. |
| **RFC 7807 problem+json errors** | Ad-hoc error bodies | Standard, machine-readable, stable `type` URIs. |
| **Single replica by default** | Leader election | SQLite is single-writer; the PDB keeps one pod available during node drains. |

---

## 12. Known limitations

Stated plainly, because a security tool should be honest about its edges.

| Area | Current behaviour | Impact / workaround |
|---|---|---|
| **Replay protection** | Signature covers the body only; no timestamp or nonce. | A captured valid alert can be re-sent. Deduplication and the circuit breaker bound the damage; terminate TLS and restrict ingress with NetworkPolicy. |
| **Guard reasons** | The typed reasons (`protected_namespace`, `exempt_label`, `dry_run_enabled`, `circuit_breaker_open`, …) are computed and unit-tested, but not stored on the incident nor logged. Only the matched rule and the effective action are persisted. | To see that a guard fired, compare the incident's `action` with the matched rule's configured action (`GET /api/v1/policies`). Persisting reasons in the audit trail is the next logical improvement. |
| **Dedup scope** | Key includes a time bucket (default 5 min). | A later alert for the same pod in a new bucket opens a second incident. Policies are additive, so containment holds. |
| **`audit_only` incidents** | Stored as `pending` (never `isolated`), so the TTL reaper does not close them. | Close with `POST …/release`; the reconciler also closes them when the pod disappears. |
| **Playbook reload** | The store supports atomic hot-swap internally, but no endpoint or file watcher triggers it; `POST /policies/validate` is a dry run. | Roll the deployment after changing the ConfigMap (the Helm chart supports this). |
| **Outbound notifications** | The dispatcher and signed webhook client are implemented and tested, but not yet wired into the binary's startup. | Poll `GET /incidents` or scrape `/metrics` meanwhile. |
| **Forensic storage** | Bundles are stored in SQLite on the PVC (not S3). | Use an encrypted `StorageClass`; export via the API. |
| **High availability** | Single writer (SQLite). | Run one replica with a PDB; restart recovery is handled by the reconciler. |
| **Eviction refusal** | If `terminate_and_rollout` cannot evict (no Ready sibling, PDB refusal), the orchestrator rolls back the isolation and marks the incident `failed`; the pod is then **not** left quarantined. | Use `forensic_snapshot_and_isolate` for single-replica workloads, and watch for `failed` incidents. Keeping the isolation in place when eviction fails is a recommended improvement. |
| **IPv6 pod targeting** | The CIDR matcher is IPv4-only. | IPv6-only clusters should resolve targets via Kubernetes metadata or container id. |

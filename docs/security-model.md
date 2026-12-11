# Security Model

> What `kube-quarantine` trusts, what it refuses to trust, what it is allowed to do in your
> cluster, and how it avoids becoming the incident itself.

**Audience:** security reviewers, platform owners approving a deployment, auditors.

A tool that can isolate production pods is a high-value target and a high-impact failure mode. This
document therefore covers four questions: **who can talk to it**, **what can it touch**, **how does
it avoid harming you**, and **how do you know the artifact is genuine**.

---

## Table of contents

1. [Security posture at a glance](#1-security-posture-at-a-glance)
2. [Trust boundaries](#2-trust-boundaries)
3. [Authentication](#3-authentication)
4. [HMAC-SHA256 alert signatures](#4-hmac-sha256-alert-signatures)
5. [Kubernetes RBAC (least privilege)](#5-kubernetes-rbac-least-privilege)
6. [Anti-self-DoS protections](#6-anti-self-dos-protections)
7. [Workload and container hardening](#7-workload-and-container-hardening)
8. [Secrets management](#8-secrets-management)
9. [Data protection and audit](#9-data-protection-and-audit)
10. [Supply-chain security and Cosign](#10-supply-chain-security-and-cosign)
11. [Secure-engineering rules enforced in code](#11-secure-engineering-rules-enforced-in-code)
12. [Hardening checklist for production](#12-hardening-checklist-for-production)
13. [Known limitations and residual risk](#13-known-limitations-and-residual-risk)
14. [Vulnerability reporting](#14-vulnerability-reporting)

---

## 1. Security posture at a glance

| Property | Mechanism |
|---|---|
| Authenticated ingestion | HMAC-SHA256 over the raw request body, constant-time comparison, rotation-ready (two secrets) |
| Authenticated operations | Bearer token on every operator route, constant-time comparison |
| Least-privilege cluster access | Namespaced-by-need ClusterRole: no `Secrets`, no `pods/delete`, no `exec` |
| Cannot take the cluster down | Protected namespaces, exempt label, dry-run, circuit breaker, ambiguity refusal |
| Reversible by design | Every action is a labelled object with a deterministic name; idempotent cleanup |
| Tamper-evident evidence | SHA-256 digest per forensic bundle, append-only audit trail |
| Minimal attack surface | Static musl binary on distroless, non-root, read-only root filesystem, all capabilities dropped |
| Memory-safe core | Rust, `unsafe_code = "forbid"`, `unwrap`/`expect`/`panic` denied |
| Verifiable supply chain | `cargo deny`, Trivy gate on HIGH/CRITICAL, keyless Cosign signature, pinned lockfile |

---

## 2. Trust boundaries

```text
   UNTRUSTED                       SEMI-TRUSTED                        TRUSTED
 ─────────────────             ───────────────────             ─────────────────────

 Internet / other pods ──┐
                         │  ┌──────────────────┐
 Wazuh Manager ──HMAC───▶├─▶│ kube-quarantine  │──ServiceAccount──▶ Kubernetes API
 (data inside the alert  │  │   (this service) │                    (authorises by RBAC)
  is attacker-influenced)│  │                  │──file (PVC)──────▶ SQLite database
                         │  └──────────────────┘
 Operator ───Bearer─────▶┘
```

Two points deserve emphasis:

1. **The *content* of an authenticated alert is still attacker-influenced.** An attacker who
   compromises a pod can choose its hostname, log lines and process names, all of which flow into
   Wazuh alerts. The service therefore validates every identifier it extracts (RFC 1123 pod and
   namespace names, bounded id lengths) and refuses ambiguous targets rather than trusting a
   plausible-looking one.
2. **An authenticated alert can only trigger a bounded set of actions.** The signature proves who
   sent it, not that the requested reaction is safe. Guards bound the impact regardless.

---

## 3. Authentication

Each interface uses the credential matching its threat model.

| Interface | Credential | Enforced by | Failure |
|---|---|---|---|
| `POST /api/v1/alerts/wazuh` | `X-Wazuh-Signature: sha256=<hmac>` | Orchestrator, before parsing | `401 Unauthorized` |
| `GET /incidents`, `GET /incidents/{id}`, `POST /incidents/{id}/release` | `Authorization: Bearer <token>` | Middleware `require_bearer_auth` | `401 Unauthorized` |
| `GET /policies`, `POST /policies/validate` | `Authorization: Bearer <token>` | Same middleware | `401 Unauthorized` |
| `/healthz`, `/readyz`, `/metrics` | none | n/a | n/a |

### Bearer token verification

- Scheme prefix is matched case-insensitively (`Bearer` / `bearer`); empty tokens are rejected.
- The comparison is **constant-time** (`subtle::ConstantTimeEq`). When lengths differ, a dummy
  comparison is still performed so timing does not reveal the expected length.
- The expected token is held in a type whose `Debug` output is `[REDACTED]`.

### Why two credentials instead of one

The HMAC secret lives on the Wazuh Manager; the API token lives with humans and tooling. Compromise
of one does not grant the other's capability: a stolen operator token cannot inject alerts, and a
stolen HMAC secret cannot release quarantines or read incident data.

### Operator accountability

`POST …/release` requires a non-empty `operator` and `reason`, both written to the audit trail
and stamped on the pod (`quarantine.security/released-by`). Note that the operator name is
caller-supplied; it is an accountability aid, not an identity assertion. For strong identity, front
the API with an authenticating proxy or service mesh (see [§12](#12-hardening-checklist-for-production)).

---

## 4. HMAC-SHA256 alert signatures

### Protocol

```text
 Wazuh integrator                                         kube-quarantine
 ────────────────                                         ───────────────
 body = alert JSON (raw bytes)
 sig  = HMAC-SHA256(secret, body)
 POST  body
       X-Wazuh-Signature: sha256=<hex(sig)>   ───────▶   raw = request bytes (unmodified)
       X-Request-Id: <uuid>                               for s in [primary, secondary?]:
                                                              exp = HMAC-SHA256(s, raw)
                                                              matched |= ct_eq(exp, provided)
                                                          matched ? continue : 401
```

### Properties

| Property | Detail |
|---|---|
| **Signs raw bytes** | The signature covers the exact request body before any JSON parsing, so re-serialisation tricks (key order, whitespace, duplicate keys) cannot be used to smuggle a different payload past verification. |
| **Verified before parsing** | An unauthenticated caller never reaches the JSON parser or any Kubernetes code. |
| **Constant time** | Digests are compared with `subtle::ConstantTimeEq`; both secrets are always evaluated, so timing does not reveal which one matched. |
| **Strict header format** | `sha256=<64 hex chars>` (prefix case-insensitive). Wrong length, non-hex, or an unknown `algo=` prefix is rejected as malformed. |
| **Rotation without downtime** | A secondary secret is accepted alongside the primary. See the procedure in [wazuh-setup.md](wazuh-setup.md#11-rotating-secrets-without-downtime). |
| **No empty keys** | The verifier refuses an empty secret. (An *unset* environment variable falls back to a development placeholder; see [§8](#8-secrets-management).) |
| **Body limit** | 1 MiB maximum, bounding HMAC and parse cost. |

### Generating a secret

```bash
openssl rand -hex 32        # 256 bits of entropy
```

### Reference verification in shell

```bash
printf '%s' "$BODY" | openssl dgst -sha256 -hmac "$SECRET" -hex | awk '{print "sha256="$NF}'
```

---

## 5. Kubernetes RBAC (least privilege)

The Helm chart creates one `ClusterRole` bound to the controller's `ServiceAccount`. It is
deliberately narrow:

| API group | Resource | Verbs | Why it is needed |
|---|---|---|---|
| core | `pods` | `get`, `list`, `watch`, `patch` | Resolve the target pod; **patch** only its labels/annotations (quarantine markers) |
| core | `pods/log` | `get`, `list` | Forensic log capture |
| core | `events` | `get`, `list` | Forensic event capture |
| core | `pods/eviction` | `create` | PDB-aware eviction (`terminate_and_rollout`) |
| `networking.k8s.io` | `networkpolicies` | `get`, `list`, `watch`, `create`, `patch`, `delete` | Create/repair/remove quarantine policies |

### What it deliberately **cannot** do

| Capability | Granted? | Consequence |
|---|---|---|
| Read `Secrets` | **No** | A compromised controller cannot read cluster credentials. Its own secrets arrive as env vars from a Secret in its own namespace. |
| `pods/delete` | **No** | Pods can only leave through the **Eviction** API, which honours `PodDisruptionBudget`s. There is no path to force-delete workloads. |
| `pods/exec`, `pods/attach`, `pods/portforward` | **No** | No code execution or data access inside workloads. |
| Create/modify `Deployments`, `Roles`, `ClusterRoles`, `ServiceAccounts` | **No** | No privilege escalation path via RBAC objects. |
| Touch `Nodes` | **No** | No node-level action. |

### Blast radius of a compromised controller

An attacker holding this ServiceAccount could: **list** pods and read their logs and events
cluster-wide, **relabel** pods, **create or delete NetworkPolicies**, and **evict** pods (subject to
PDBs). That is a real DoS and information-disclosure capability, which is why the service is
network-isolated itself ([§7](#7-workload-and-container-hardening)) and why you should restrict who
can reach its port. It cannot read secrets, run code in pods or escalate through RBAC.

> **Tightening option.** Cluster-wide scope is required because incidents can occur in any
> namespace. If your quarantine scope is limited, replace the `ClusterRole` with per-namespace
> `Role`s in the namespaces you protect.

### Field ownership

All server-side applies use the field manager `kube-quarantine`. Objects it creates carry
`app.kubernetes.io/managed-by=kube-quarantine`, which is also the selector the reconciler uses, so
the service only ever deletes policies **it** created.

---

## 6. Anti-self-DoS protections

A security automation that can be tricked into mass isolation is an attack tool. Defences are
layered, and each is enforced in code rather than convention.

```text
  alert
    │
    ▼   ┌────────────────────────────────────────────────────────────────┐
  [1]───│ HMAC verified          forged alerts never get this far        │
    │   └────────────────────────────────────────────────────────────────┘
    ▼   ┌────────────────────────────────────────────────────────────────┐
  [2]───│ Unambiguous target     0 or >1 pod matches → refuse            │
    │   │                        host-network pods excluded              │
    ▼   └────────────────────────────────────────────────────────────────┘
    ▼   ┌────────────────────────────────────────────────────────────────┐
  [3]───│ Protected namespaces   kube-system, kube-public, kube-node-    │
    │   │                        lease, wazuh, cert-manager (+ yours)    │
    ▼   └────────────────────────────────────────────────────────────────┘
    ▼   ┌────────────────────────────────────────────────────────────────┐
  [4]───│ Exempt label           quarantine.security/exempt=true         │
    │   └────────────────────────────────────────────────────────────────┘
    ▼   ┌────────────────────────────────────────────────────────────────┐
  [5]───│ Dry-run                global or playbook level                │
    │   └────────────────────────────────────────────────────────────────┘
    ▼   ┌────────────────────────────────────────────────────────────────┐
  [6]───│ Rollout safety         eviction only for controller-managed    │
    │   │                        pods with a Ready sibling, via PDB      │
    ▼   └────────────────────────────────────────────────────────────────┘
    ▼   ┌────────────────────────────────────────────────────────────────┐
  [7]───│ Circuit breaker        ≤ N isolations / sliding window         │
    │   └────────────────────────────────────────────────────────────────┘
    ▼   ┌────────────────────────────────────────────────────────────────┐
  [8]───│ Concurrency limiter    bounded in-flight Kubernetes work       │
        └────────────────────────────────────────────────────────────────┘
```

| Control | Prevents | Failure mode when it triggers |
|---|---|---|
| Ambiguity refusal | Isolating the wrong pod | `409`, nothing changed |
| Protected namespaces | Taking down control plane / security tooling | Downgrade to `audit_only`, alert still stored |
| Exempt label | Isolating business-critical workloads | Downgrade to `audit_only` |
| Dry-run | Surprises during rollout | Downgrade to `audit_only` |
| Rollout safety + PDB | Outages caused by eviction | Downgrade or abort, never force |
| Circuit breaker | Alert floods causing mass quarantine | Further alerts become `audit_only`, still recorded |
| Concurrency limiter | Overloading the API server or the service | Requests queue (back-pressure) |
| Pod UID selector | A replacement pod inheriting a quarantine | Policy only matches the original UID |

**Downgrades leave a trace.** A downgraded alert is never dropped: it is stored as an incident whose
`action` is the *effective* action (e.g. `audit_only`) and whose `policy_name` is the rule that
matched. Comparing the two with the rule's configured action (`GET /api/v1/policies`) reveals that a
guard intervened. The engine also computes a typed reason per guard (`protected_namespace`,
`exempt_label`, `dry_run_enabled`, `circuit_breaker_open`, `no_healthy_controller_for_rollout`);
persisting those reasons on the incident is a recommended improvement (see
[§13](#13-known-limitations-and-residual-risk)).

**Recommendation.** Add the namespace running `kube-quarantine`, your ingress controller, DNS and
mesh control plane to `guards.protected_namespaces`. Details in [playbooks.md](playbooks.md#6-guards-safety-rails).

---

## 7. Workload and container hardening

### Image

- Multi-stage build; final stage is `gcr.io/distroless/static-debian12:nonroot`: no shell, no
  package manager, no libc.
- Fully static `musl` binary, stripped.
- Built with `--locked` against the committed `Cargo.lock` for reproducible dependency resolution.
- Runs as UID/GID **65532**.

### Pod security context (Helm defaults)

```yaml
podSecurityContext:
  runAsNonRoot: true
  runAsUser: 65532
  runAsGroup: 65532
  fsGroup: 65532
  seccompProfile: { type: RuntimeDefault }
securityContext:
  allowPrivilegeEscalation: false
  readOnlyRootFilesystem: true
  capabilities: { drop: [ALL] }
```

Writable paths are limited to the data volume (SQLite) and `/tmp`. This profile satisfies the
Kubernetes **`restricted`** Pod Security Standard.

### Network posture of the controller itself

The chart installs a `NetworkPolicy` for the controller:

| Direction | Allowed |
|---|---|
| Ingress | TCP 8080, optionally only from `networkPolicy.allowedIngressNamespaces` |
| Egress | DNS (kube-dns, 53/udp+tcp); TCP 443 and 6443 (Kubernetes API, HTTPS webhooks) |

Set `allowedIngressNamespaces` to the Wazuh and Prometheus namespaces to stop arbitrary pods from
reaching the API.

### Availability

`PodDisruptionBudget` (`minAvailable: 1`), liveness and readiness probes, graceful shutdown on
`SIGTERM`/`SIGINT` (HTTP server drains, background workers stop at a safe point), and request
timeouts (30 s) with a 1 MiB body cap.

---

## 8. Secrets management

| Secret | Where it lives | How it reaches the process |
|---|---|---|
| Wazuh HMAC secret (primary) | Kubernetes `Secret`, key `WAZUH_HMAC_SECRET` | env `KQ_WAZUH_HMAC_SECRET` via `secretKeyRef` |
| Wazuh HMAC secret (secondary, optional) | same Secret, key `WAZUH_HMAC_SECRET_SECONDARY` | env `KQ_WAZUH_HMAC_SECRET_SECONDARY` (`optional: true`) |
| Operator API token | same Secret, key `API_BEARER_TOKEN` | env `KQ_API_TOKEN` |

Principles applied:

- Secrets are referenced by an **existing** Secret name; the chart never templates secret values, so
  they do not enter Helm release history or `values.yaml` files in Git.
- The ClusterRole grants **no read access** to Secrets. The pod receives its secrets through the
  kubelet, not the API.
- Secret-holding types render as `[REDACTED]` in `Debug` output; secrets are never written to log
  statements.
- Use an external secrets operator, Sealed Secrets or a CSI secrets driver for lifecycle and
  rotation in production.

> **Development fallback.** If `KQ_WAZUH_HMAC_SECRET` or `KQ_API_TOKEN` is unset, the binary falls
> back to documented development placeholder values so local runs work out of the box. These are
> public and must never be used outside a laptop. Production deployments must always supply the
> Secret (see [§13](#13-known-limitations-and-residual-risk)).

---

## 9. Data protection and audit

### What is stored

| Table | Content | Sensitivity |
|---|---|---|
| `incidents` | Pod/namespace identity, rule, severity, status, timestamps | Medium |
| `incident_audit_log` | Append-only who/what/when for each transition | Medium (accountability record) |
| `forensic_snapshots` | Container logs, pod status, events, SHA-256 digest | **High** (logs may contain secrets or personal data) |

### Controls

- The database is a private file on the controller's PVC, in WAL mode, with foreign keys enforced;
  audit and snapshot rows are cascade-linked to their incident.
- **Integrity:** each forensic bundle carries a SHA-256 over timestamp, logs, status and events.
  Recompute and compare to detect modification after capture.
- **Bounded capture:** 256 KiB maximum per container, 10 000 lines maximum per rule.
- **Auditability:** every state change appends `{timestamp, actor, event, detail}` in the same
  transaction as the state change, so the trail cannot be missing a step that happened.
- **At-rest encryption:** not performed by the application. Use an encrypted `StorageClass` and
  restrict PVC access.
- **Retention:** no automatic purge yet. Export evidence via `GET /api/v1/incidents/{id}` into your
  archive and apply your own retention policy.

### Error disclosure

Errors are RFC 7807 `application/problem+json` with stable `type` URIs. `detail` may include
upstream Kubernetes error text, which is useful for operators; keep the API off untrusted networks.

---

## 10. Supply-chain security and Cosign

### Pipeline controls

| Stage | Control | Enforcement |
|---|---|---|
| Commit | Imperative commit messages, no conventional prefixes | CI job fails the PR |
| Build | `cargo fmt --check`, `clippy -D warnings`, full test suite | CI |
| Dependencies | `cargo deny check`: advisories (RustSec), licence allow-list, banned/yanked crates | CI, `yanked = "deny"` |
| Helm | `helm lint` and template rendering | CI |
| Image | Build, run read-only smoke test, **Trivy** scan | CI; release fails on fixable `HIGH`/`CRITICAL` |
| Integration | End-to-end quarantine and release on a real **KinD** cluster | CI |
| Release | Multi-arch (`amd64`, `arm64`) build, Trivy, **Cosign signature**, OCI Helm chart | Tag `v*` |

The two `cargo deny` advisory exceptions in `deny.toml` each carry a written justification
(OpenSSL-only advisory while the project uses `rustls` exclusively; a pinned SQLite binding whose
files are private to the pod). Exceptions are documented, never silent.

### Verifying a released image with Cosign

Images are signed **keyless** with Sigstore: the signing identity is the GitHub Actions workflow,
recorded in the public transparency log. No long-lived private key exists to steal.

```bash
cosign verify ghcr.io/<owner>/kube-quarantine:<tag> \
  --certificate-identity-regexp 'https://github.com/<owner>/kube-quarantine/\.github/workflows/release\.yml@refs/tags/v.*' \
  --certificate-oidc-issuer https://token.actions.githubusercontent.com
```

A successful verification proves that the image was built by **this repository's release
workflow** from a tagged commit. Enforce it cluster-side with an admission policy (Kyverno
`verifyImages`, Sigstore policy-controller, or Ratify) so unsigned images cannot run.

Pin the verified digest in production. The chart builds the image reference as
`<repository>:<tag>`, and the `tag@sha256:…` form is valid, so no chart change is required:

```bash
helm upgrade --install kube-quarantine oci://ghcr.io/<owner>/charts/kube-quarantine \
  --set image.repository=ghcr.io/<owner>/kube-quarantine \
  --set image.tag="<version>@sha256:<verified-digest>"
```

(The default `image.repository` in `values.yaml` is a placeholder; always set it to the registry
path your release workflow published to.)

> SBOM generation (CycloneDX) is on the roadmap but not yet part of the release workflow. Trivy
> can generate one from the published image in the meantime:
> `trivy image --format cyclonedx --output sbom.cdx.json ghcr.io/<owner>/kube-quarantine:<tag>`.

---

## 11. Secure-engineering rules enforced in code

These are compiler and linter gates, not guidelines. A violation fails the build.

| Rule | Mechanism | Security value |
|---|---|---|
| No `unsafe` | `unsafe_code = "forbid"` | Memory safety guaranteed by the compiler across the crate |
| No panics on bad input | Clippy `unwrap_used`, `expect_used`, `panic`, `todo`, `unimplemented` = **deny** | Hostile input becomes a typed error and an HTTP response, never a crash |
| No stray output | `print_stdout`, `print_stderr`, `dbg_macro` = deny | All output goes through structured, filterable `tracing` |
| Typed identifiers | Newtypes validated at construction (`PodName`, `NamespaceName`, `RuleId`, `AgentId`, `IncidentId`) | Prevents parameter confusion and injection of malformed names into API calls |
| Typed errors | `thiserror` hierarchy mapped to HTTP statuses | No ad-hoc string errors leaking through |
| Strict deserialisation | `deny_unknown_fields` on playbooks | Typos and injected keys fail loudly |
| Atomic state | SQLite transactions for incident + audit | No half-written records |
| Idempotent infrastructure calls | Server-Side Apply, deterministic names, 404-tolerant deletes | Safe retries and crash recovery |
| Bounded resources | Body limit, timeouts, semaphore, bounded channels, capped log capture | No unbounded memory or fan-out |

---

## 12. Hardening checklist for production

- [ ] **Real secrets** provisioned (`openssl rand -hex 32`), no development fallbacks in use.
- [ ] CNI verified to **enforce** `NetworkPolicy` (test with a throwaway pod).
- [ ] `networkPolicy.allowedIngressNamespaces` limited to Wazuh and Prometheus.
- [ ] **TLS** terminated in front of the service for any traffic leaving the cluster; consider mTLS
      through a mesh.
- [ ] Source IP of the alert path restricted to the Wazuh Manager (Ingress allow-list / firewall).
- [ ] `guards.protected_namespaces` includes the controller's own namespace, ingress, DNS, mesh and
      monitoring.
- [ ] Rolled out with `dry_run: true` first; reviewed audit before going live.
- [ ] Circuit breaker sized to what on-call can triage.
- [ ] Image **signature verified** and enforced by admission policy; deployed by digest.
- [ ] Encrypted `StorageClass` for the data PVC; backup and retention defined for evidence.
- [ ] Prometheus alerts on bursts of `kq_quarantine_actions_total`, on `failed` incidents (poll `GET /incidents?status=failed`), and on `audit_only` incidents for rules that normally isolate (a sign a guard or the circuit breaker is firing).
- [ ] Operator access fronted by SSO-aware proxy if you need per-user identity on releases.
- [ ] Secrets rotation scheduled using the dual-secret procedure.

---

## 13. Known limitations and residual risk

Documented openly so you can decide on compensating controls.

| # | Limitation | Risk | Compensating control |
|---|---|---|---|
| 1 | **No replay protection.** The signature covers the body only; there is no timestamp or nonce check, and `X-Request-Id` is logged but not enforced. | An attacker who captures a valid signed request can resend it. | Deduplication absorbs repeats within a window; circuit breaker bounds mass effects; TLS prevents capture in transit; restrict source IPs. |
| 2 | **Bearer token is not required on the alert route.** The Wazuh integrator sends `Authorization: Bearer …` there, but alert authentication is HMAC-only. | An HMAC-secret compromise alone is sufficient to inject alerts. | Treat the HMAC secret as the sole credential for that route: strong random value, restricted network path, rotation. |
| 3 | **Development secret fallbacks** exist for local convenience. | A misconfigured deployment would run with known values. | Always mount the Secret; add a readiness gate or admission policy requiring it. Recommended hardening: fail closed when unset outside dev mode. |
| 4 | **Operator identity is self-declared** in the release request body. | Audit trail records whatever name is supplied. | Put the API behind an authenticating proxy that sets and verifies identity. |
| 5 | **No TLS in the application.** | Plaintext HTTP inside the cluster. | Ingress or service-mesh TLS/mTLS. |
| 6 | **Forensic data at rest is unencrypted** by the app. | Logs in snapshots may contain secrets. | Encrypted storage class; short retention; restricted PVC access. |
| 7 | **DNS stays open** during quarantine. | Possible DNS tunnelling exfiltration. | DNS egress filtering or a DNS-aware policy engine; use a custom playbook without DNS if your CNI allows it. |
| 8 | **Cluster-wide RBAC scope.** | Controller compromise has cluster-wide read of pods/logs/events and NetworkPolicy write. | Network-isolate the controller, restrict ingress, or scope to per-namespace Roles. |
| 9 | **Outbound notifications not yet wired** into the running binary. | No push alerting from the service itself. | Scrape `/metrics`, poll `/incidents`. |
| 10 | **Guard reasons are not persisted.** The typed reason for a downgrade is computed but only the matched rule and effective action are stored. | Harder post-incident explanation of *why* a pod was not isolated. | Compare incident `action` with the rule's configured action; keep dry-run observation periods. |
| 11 | **SBOM not yet generated** in the release workflow. | Reduced component transparency. | Generate with Trivy or Syft from the signed image. |

---

## 14. Vulnerability reporting

Please report suspected vulnerabilities **privately** through GitHub's *Security → Report a
vulnerability* (private advisory) on the repository, rather than opening a public issue. Include the
affected version, reproduction steps and impact. Reports are treated as confidential until a fix is available.

# Playbook Reference

> The declarative YAML language that decides **what `kube-quarantine` does** when an alert
> arrives, plus the SOC practices for writing playbooks you can trust in production.

**Audience:** SOC analysts and detection engineers. No Rust knowledge required.

---

## Table of contents

1. [Concepts in 60 seconds](#1-concepts-in-60-seconds)
2. [Complete example](#2-complete-example)
3. [Schema reference](#3-schema-reference)
4. [Evaluation semantics](#4-evaluation-semantics)
5. [Actions](#5-actions)
6. [Guards (safety rails)](#6-guards-safety-rails)
7. [Validation rules](#7-validation-rules)
8. [The default playbook, explained](#8-the-default-playbook-explained)
9. [Recipes](#9-recipes)
10. [SOC best practices](#10-soc-best-practices)
11. [Testing and rollout workflow](#11-testing-and-rollout-workflow)
12. [Anti-patterns](#12-anti-patterns)

---

## 1. Concepts in 60 seconds

A playbook is one YAML file with two parts:

- **`rules`**: an ordered list of *"if the alert and the pod look like this, do that"*.
- **`guards`**: platform-level safety limits that apply **after** a rule matched and can only make
  the response *safer*.

```text
 alert + pod ──▶ ┌──────────────────────┐    ┌───────────────────┐
                 │ RULES                │    │ GUARDS            │
                 │ highest priority     │───▶│ protected ns?     │──▶ effective
                 │ matching rule wins   │    │ exempt label?     │    action
                 │ → proposed action    │    │ dry-run?          │
                 └──────────────────────┘    │ rollout safe?     │
                                             │ circuit breaker?  │
                                             └───────────────────┘
```

Two properties make playbooks safe to operate:

1. **Deterministic.** Same alert + same pod + same playbook = same decision, every time.
2. **Explainable.** The engine returns a typed decision: matched rule, *proposed* action,
   *effective* action and the reason of each guard that intervened. The incident stores the matched
   rule (`policy_name`) and the effective action (`action`); comparing the two with the rule's
   configured action tells you when a guard downgraded the response.

---

## 2. Complete example

```yaml
api_version: quarantine.security/v1alpha1

guards:
  dry_run: false
  protected_namespaces: [monitoring, ingress-nginx, payments-core]
  circuit_breaker_max_isolations: 10
  circuit_breaker_window_seconds: 300

rules:
  - name: container-escape
    description: Critical attack on a container; contain, preserve evidence, replace the pod
    priority: 200
    enabled: true
    match:
      min_level: 15
      rule_groups: [attack, rootkit, docker]
    action:
      type: terminate_and_rollout
      ttl_seconds: 14400
      forensic_tail_lines: 1000

  - name: crypto-miner-outbound
    description: Isolate but keep the pool endpoint reachable for traffic analysis
    priority: 120
    match:
      rule_ids: ["100210"]
      namespaces: [batch, ci]
      pod_labels: { tier: worker }
    action:
      type: forensic_snapshot_and_isolate
      ttl_seconds: 7200
      allowed_egress:
        - cidr: 10.20.0.15/32
          port: 9200
          protocol: TCP
          description: SIEM ingest

  - name: observe-everything-else
    priority: 10
    match: { min_level: 7 }
    action: { type: audit_only }
```

---

## 3. Schema reference

All objects use **strict parsing**: an unknown key is an error, not silently ignored. A typo such
as `min_lvl` is caught at load time, never at 3 a.m. during an incident.

### 3.1 Top level

| Key | Type | Default | Description |
|---|---|---|---|
| `api_version` | string | `quarantine.security/v1alpha1` | Must equal the supported version. |
| `guards` | object | see below | Global safety settings. |
| `rules` | list of rule | `[]` | Remediation rules. |

### 3.2 `guards`

| Key | Type | Default | Description |
|---|---|---|---|
| `dry_run` | bool | `false` | Force every action that would change the cluster down to `audit_only`. |
| `protected_namespaces` | list of string | `[]` | Extra namespaces that can never be isolated, added to the built-in list ([§6](#6-guards-safety-rails)). |
| `circuit_breaker_max_isolations` | int ≥ 1 | `10` | Max automatic isolations per window. |
| `circuit_breaker_window_seconds` | int ≥ 10 | `300` | Sliding window length. |

The service-level `config.dryRun` (Helm) / `KQ_DRY_RUN` and `guards.dry_run` are **OR-ed**: either
one enables dry-run.

### 3.3 `rules[]`

| Key | Type | Default | Description |
|---|---|---|---|
| `name` | string | required | Unique, non-empty. Stored on incidents and in the audit trail. |
| `description` | string | none | Free text for humans. |
| `priority` | int | `0` | Higher is evaluated first. |
| `enabled` | bool | `true` | Set `false` to disable without deleting. |
| `match` | object | required | Selectors ([§3.4](#34-match)). At least one criterion is required. |
| `action` | object | required | What to do ([§3.5](#35-action)). |

### 3.4 `match`

| Key | Type | Matches when… |
|---|---|---|
| `min_level` | int 0-16 | alert level ≥ value |
| `max_level` | int 0-16 | alert level ≤ value |
| `rule_ids` | list of string | alert rule id is **any** of the listed ids |
| `rule_groups` | list of string | alert has **any** of the listed groups |
| `mitre_ids` | list of string | alert carries **any** of the listed MITRE ATT&CK ids (e.g. `T1059.004`) |
| `namespaces` | list of string | the pod's namespace is **any** of the listed |
| `pod_labels` | map string→string | the pod has **all** listed label key/value pairs |

**Combination logic:** every criterion you specify must hold (**AND** across keys). Within a list,
one element is enough (**OR**), except `pod_labels` where **all** pairs must be present. A key that
is omitted or empty is a wildcard. Level bounds are inclusive.

### 3.5 `action`

| Key | Type | Default | Description |
|---|---|---|---|
| `type` | enum | required | `audit_only`, `network_isolate`, `forensic_snapshot_and_isolate`, `terminate_and_rollout` |
| `ttl_seconds` | int ≥ 60 | none | Auto-release after this delay. Omit to keep the quarantine **until a human releases it**. |
| `allowed_egress` | list of egress | `[]` | Extra destinations the quarantined pod may still reach. |
| `forensic_tail_lines` | int 1-10000 | `500` | Log lines captured per container (forensic actions only). |

`allowed_egress[]` entries:

| Key | Type | Description |
|---|---|---|
| `cidr` | string | `<ip>/<prefix>`, IPv4 or IPv6 |
| `port` | int 1-65535 | Destination port |
| `protocol` | `TCP` or `UDP` | Transport protocol (uppercase) |
| `description` | string | Optional, for humans |

---

## 4. Evaluation semantics

```text
1. Drop rules where enabled == false
2. Sort remaining rules by priority, descending   (ties keep file order)
3. Walk the list; the FIRST rule whose `match` is true wins
4. No rule matched?  → decision = audit_only, matched_rule = none
5. Run the guard chain on the winning rule's action
6. Result: PolicyDecision { matched_rule, proposed_action, effective_action,
                            ttl, allowed_egress, forensic_tail_lines,
                            blocked_reasons[], circuit_breaker_tripped }
```

**First match wins, not best match.** Put the most specific and most severe rules at the top. A
broad low-priority rule is a safe catch-all; a broad **high**-priority rule shadows everything
below it.

### Worked example

Alert: level 14, groups `[syscheck, attack, container]`, pod in `shop` labelled `tier=backend`,
default playbook.

| Rule | Priority | Result |
|---|---|---|
| `critical-container-escape-or-rootkit` | 200 | needs level ≥ 15: **no** (14) |
| `critical-reverse-shell-forensic-isolation` | 150 | level ≥ 14: **match** → stop |
| `high-severity-network-quarantine` | 100 | not evaluated |

Proposed action `forensic_snapshot_and_isolate`; guards then decide whether it is also the
effective action.

---

## 5. Actions

Actions are graduated: each one includes the guarantees of the previous.

| Action | Cluster mutation | Forensics | Pod deleted | Typical use |
|---|---|---|---|---|
| `audit_only` | none | no | no | Observe, tune, dry-run |
| `network_isolate` | NetworkPolicy + labels | no | no | Contain a suspicious workload quickly |
| `forensic_snapshot_and_isolate` | NetworkPolicy + labels | **yes, first** | no | Active compromise; keep evidence |
| `terminate_and_rollout` | NetworkPolicy + labels + eviction | **yes, first** | **evicted** | Confirmed compromise of a replicated workload |

Execution order for `terminate_and_rollout`: **capture evidence → isolate → evict**. Evidence is
always captured while the pod is still running and before the network is cut.

What a quarantined pod can still do: resolve DNS via `kube-dns`, reach the configured Wazuh/SIEM
collector, and reach anything listed in `allowed_egress`. **All ingress is denied.**

### TTL behaviour

| `ttl_seconds` | Outcome |
|---|---|
| set | A background reaper releases the pod when it elapses; incident becomes `expired`. |
| omitted | Quarantine stays until `POST /api/v1/incidents/{id}/release`. |

For anything that implies compromise, **prefer no TTL or a long one**: an automatic release of a
pod an attacker still controls restores their access.

---

## 6. Guards (safety rails)

Guards run **after** a rule matched, in this fixed order. The first that applies determines the
outcome. They apply only to actions that change the cluster (everything except `audit_only`).

| # | Guard | Condition | Effect | Reason code (in the decision) |
|---|---|---|---|---|
| 1 | Protected namespace | Pod in built-in or configured protected namespace | → `audit_only` | `protected_namespace` |
| 2 | Exempt label | Pod has `quarantine.security/exempt=true` | → `audit_only` | `exempt_label` |
| 3 | Dry-run | Global or playbook dry-run enabled | → `audit_only` | `dry_run_enabled` |
| 4 | Rollout safety | `terminate_and_rollout` but the pod has no rollout-capable controller (`ReplicaSet`, `Deployment`, `StatefulSet`, `DaemonSet`), e.g. a bare pod | → `forensic_snapshot_and_isolate` | `no_healthy_controller_for_rollout` |
| 5 | Circuit breaker | ≥ N isolations already in the sliding window | → `audit_only` | `circuit_breaker_open` |

**Built-in protected namespaces** (cannot be removed): `kube-system`, `kube-public`,
`kube-node-lease`, `wazuh`, `cert-manager`. Add your own through `guards.protected_namespaces`.

**Exempt label.** Apply to a workload that must never be auto-isolated, such as a payment
gateway. Prefer exempting at the workload template level (Deployment `spec.template.metadata`):

```yaml
metadata:
  labels:
    quarantine.security/exempt: "true"
```

**Circuit breaker.** A sliding window counts automatic isolations. When the limit is reached, new
alerts are still recorded (as `audit_only`) so you keep full visibility, but nothing else is
isolated until old entries age out. This turns a forged-alert flood or a noisy rule into a bounded
event instead of a cluster-wide outage.

**Guards can only reduce impact.** They never upgrade an action. A rule author cannot disable them
from inside a rule.

**Eviction has its own last-mile check.** The rollout guard verifies the *controller*. At eviction
time the service additionally requires at least one **Ready sibling replica**, and evicts through
the `Eviction` API so `PodDisruptionBudget`s apply. If that check or the API refuses, the
remediation is rolled back and the incident ends as `failed` (HTTP `409`), see the note in
[architecture.md](architecture.md#12-known-limitations).

> Add the namespace where `kube-quarantine` itself runs, and your ingress controller, DNS and
> service-mesh control plane to `protected_namespaces`. Isolating your own security tooling is a
> self-inflicted outage.

---

## 7. Validation rules

A playbook is validated when loaded; an invalid file prevents startup, and a failed reload never
replaces the active configuration. You can check a file at any time without
side-effects:

```bash
jq -Rs '{yaml: .}' policies/default-playbooks.yaml | \
  curl -s -X POST localhost:8080/api/v1/policies/validate \
    -H "Authorization: Bearer $KQ_API_TOKEN" -H 'Content-Type: application/json' -d @- | jq
```

| Rule | Error if violated |
|---|---|
| `api_version` equals `quarantine.security/v1alpha1` | unsupported api_version |
| YAML parses and has **no unknown keys** | invalid YAML syntax |
| `rules[].name` non-empty and **unique** | duplicate / empty rule name |
| `match` has **at least one** criterion | matcher must specify at least one selector |
| `min_level`, `max_level` ≤ 16 | exceeds max Wazuh level |
| `min_level` ≤ `max_level` | min cannot exceed max |
| `ttl_seconds` ≥ 60 | ttl too short |
| `forensic_tail_lines` in 1…10000 | out of range |
| `allowed_egress`: valid CIDR, prefix ≤ 32 (v4) / 128 (v6), port ≥ 1 | invalid CIDR / port |
| `circuit_breaker_max_isolations` ≥ 1 | must be at least 1 |
| `circuit_breaker_window_seconds` ≥ 10 | must be at least 10 seconds |

Successful response:

```json
{ "valid": true, "api_version": "quarantine.security/v1alpha1",
  "rule_count": 4,
  "rule_names": ["critical-container-escape-or-rootkit", "critical-reverse-shell-forensic-isolation", "high-severity-network-quarantine", "medium-severity-audit-observation"] }
```

Failure is an `application/problem+json` `422` whose `detail` names the rule and the field.

> **Applying changes.** The playbook is loaded at startup from the mounted ConfigMap. After
> editing `playbooks.inlineYaml`, run `helm upgrade`; the pod restarts with the new rules.
> `GET /api/v1/policies` shows what is currently active in memory.

---

## 8. The default playbook, explained

Shipped in `policies/default-playbooks.yaml` and in the Helm chart's `values.yaml`.

| Priority | Rule | Matches | Action | TTL |
|---|---|---|---|---|
| 200 | `critical-container-escape-or-rootkit` | level ≥ 15 **and** group `attack`, `rootkit` or `docker` | `terminate_and_rollout` (1000 log lines) | 4 h |
| 150 | `critical-reverse-shell-forensic-isolation` | level ≥ 14 | `forensic_snapshot_and_isolate` (500 lines) | 4 h |
| 100 | `high-severity-network-quarantine` | level 12-13 | `network_isolate` | 2 h |
| 50 | `medium-severity-audit-observation` | level 8-11 | `audit_only` | none |
| n/a | *(no rule)* | level < 8, or nothing matched | `audit_only` | none |

Resulting behaviour by level:

```text
 level  0 ─ 7   │ audit_only  (implicit: no rule matches)
 level  8 ─ 11  │ audit_only  (explicit rule, keeps a record)
 level 12 ─ 13  │ network_isolate                      TTL 2h
 level 14       │ forensic_snapshot_and_isolate        TTL 4h
 level 15+      │ forensic_snapshot_and_isolate        TTL 4h   (generic)
                │ terminate_and_rollout                TTL 4h   (if group attack|rootkit|docker)
```

Built-in guards plus `monitoring` and `ingress-nginx` are protected, with a limit of 10
isolations per 5 minutes.

---

## 9. Recipes

### 9.1 Roll out safely: observe first

```yaml
guards:
  dry_run: true            # everything becomes audit_only, decisions are still recorded
```

Review `GET /api/v1/incidents` and each incident's audit trail for a week, then set `false`.

### 9.2 Protect one critical service, quarantine the rest

Label the workload `quarantine.security/exempt: "true"` and keep your general rules. The pod is
recorded as an `audit_only` incident, so analysts still see the alert.

### 9.3 Different response per environment

```yaml
rules:
  - name: prod-high
    priority: 120
    match: { min_level: 12, namespaces: [prod] }
    action: { type: forensic_snapshot_and_isolate }     # no TTL: a human decides

  - name: dev-high
    priority: 110
    match: { min_level: 12, namespaces: [dev, staging] }
    action: { type: network_isolate, ttl_seconds: 900 } # self-heals in 15 minutes
```

### 9.4 Target a specific detection

```yaml
  - name: webshell-detected
    priority: 140
    match:
      rule_ids: ["100501"]
      mitre_ids: ["T1505.003"]
    action: { type: forensic_snapshot_and_isolate, forensic_tail_lines: 2000 }
```

### 9.5 Keep a pod observable by your SIEM while isolated

```yaml
    action:
      type: network_isolate
      allowed_egress:
        - { cidr: 10.20.0.15/32, port: 9200, protocol: TCP, description: SIEM ingest }
```

### 9.6 Only act on tier-labelled workloads

```yaml
    match:
      min_level: 12
      pod_labels: { tier: backend, env: prod }   # BOTH labels required
```

### 9.7 Disable a noisy rule without losing it

```yaml
  - name: medium-severity-audit-observation
    enabled: false
```

---

## 10. SOC best practices

**Graduate your response.** Reserve disruptive actions for high-confidence detections. Use
`audit_only` to *measure* a rule's false-positive rate before it can isolate anything.

**Prefer containment over deletion.** `network_isolate` and `forensic_snapshot_and_isolate` keep the
process alive and inspectable. Use `terminate_and_rollout` only for replicated, stateless workloads
where a replacement is cheap and evidence has been captured.

**Match on stable, high-signal selectors.** `rule_ids` and `mitre_ids` express *what happened*;
levels express *how bad Wazuh thinks it is*. Combine them rather than relying on level alone, since
a level can drift when someone tunes a rule.

**Order rules deliberately.** Specific and severe first, generic last. Leave gaps in priorities
(200, 150, 100, 50) so you can insert rules later without renumbering.

**Make the blast radius a number.** Choose `circuit_breaker_max_isolations` as the maximum number
of simultaneous quarantines your on-call team could triage, not a large default.

**Decide TTLs from the threat, not convenience.**

| Situation | TTL guidance |
|---|---|
| Probable false positives, low impact | Short (15-60 min) |
| Suspicious but unconfirmed | Medium (2-4 h), review before expiry |
| Compromise indicators | None, or ≥ 24 h; release only after investigation |

**Protect your own plumbing.** Add monitoring, ingress, DNS, mesh and this service's namespace to
`protected_namespaces`.

**Keep the evidence chain.** For any forensic action, retrieve and archive the bundle from
`GET /incidents/{id}` before releasing, then verify its `sha256_digest`.

**Treat playbooks as code.** Keep them in Git, review changes like detection rules, validate in CI
with `POST /policies/validate`, and roll out through Helm.

**Always require a release reason.** The API demands `operator` and `reason`; use them to feed your
post-incident review.

---

## 11. Testing and rollout workflow

```text
  edit YAML ─▶ validate ─▶ dry-run in staging ─▶ review audit ─▶ promote ─▶ prod (dry-run) ─▶ prod (live)
                 │                  │                  │
          POST /policies/    guards.dry_run:      GET /incidents
              validate           true            action, policy_name
```

1. **Validate** the file with the API (or in CI) before committing.
2. **Replay** representative alerts with the signed-`curl` method from
   [wazuh-setup.md](wazuh-setup.md#8-step-6---end-to-end-test) against a staging cluster.
3. **Inspect** the incident: `policy_name`, `action`, and the audit trail show which rule fired.
4. **Run in prod with `dry_run: true`** for an observation period.
5. **Go live**, then watch `kq_quarantine_actions_total` and `kq_active_isolated_pods`.

---

## 12. Anti-patterns

| Anti-pattern | Why it hurts | Instead |
|---|---|---|
| Single catch-all `min_level: 1` → `network_isolate` | One noisy rule quarantines the cluster | Keep low levels `audit_only` |
| High-priority broad rule above specific ones | Shadows everything beneath | Specific first, broad last |
| `terminate_and_rollout` on single-replica workloads | No Ready sibling exists, so eviction is refused and the whole remediation is rolled back (incident `failed`) | Use `forensic_snapshot_and_isolate` |
| Short TTL on compromise rules | Releases an attacker-controlled pod | No TTL, release manually |
| Forgetting `protected_namespaces` for custom infra | Self-inflicted outage | List every platform namespace |
| Raising the circuit breaker to "stop it from blocking" | Removes the safety net | Fix the noisy rule |
| Editing live without validating | A bad file blocks the next restart | Validate, then `helm upgrade` |

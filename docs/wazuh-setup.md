# Wazuh Integration Guide

> Step-by-step installation of `kube-quarantine` and its Wazuh Manager integration, from an empty
> cluster to a verified end-to-end quarantine in about 20 minutes.

**Audience:** SOC engineers and platform operators.
**Outcome:** a Wazuh alert of level ≥ 12 on a Kubernetes pod automatically isolates that pod, with
a full audit trail.

---

## Table of contents

1. [How the integration works](#1-how-the-integration-works)
2. [Prerequisites](#2-prerequisites)
3. [Step 1 - Generate credentials](#3-step-1---generate-credentials)
4. [Step 2 - Deploy kube-quarantine](#4-step-2---deploy-kube-quarantine)
5. [Step 3 - Install the integrator on the Wazuh Manager](#5-step-3---install-the-integrator-on-the-wazuh-manager)
6. [Step 4 - Configure `ossec.conf`](#6-step-4---configure-ossecconf)
7. [Step 5 - Restart and verify](#7-step-5---restart-and-verify)
8. [Step 6 - End-to-end test](#8-step-6---end-to-end-test)
9. [Making Wazuh alerts point at the right pod](#9-making-wazuh-alerts-point-at-the-right-pod)
10. [Choosing which alerts trigger the integration](#10-choosing-which-alerts-trigger-the-integration)
11. [Rotating secrets without downtime](#11-rotating-secrets-without-downtime)
12. [Troubleshooting](#12-troubleshooting)
13. [Uninstall](#13-uninstall)

---

## 1. How the integration works

```text
   Wazuh agent ─ event ──▶ Wazuh Manager ─ rule fires (level ≥ <level>)──┐
   (in-pod / DaemonSet)                                                  │
                                                                         ▼
                                              /var/ossec/integrations/custom-kube-quarantine.py
                                              1. read alert JSON (argv[1])
                                              2. sign raw bytes: HMAC-SHA256(secret, body)
                                              3. POST hook_url with headers:
                                                   X-Wazuh-Signature: sha256=<hex>
                                                   X-Request-Id: <uuid4>
                                                   Authorization: Bearer <api_key>
                                                                         │
                                                                         ▼
                                           kube-quarantine  POST /api/v1/alerts/wazuh
                                           verify → resolve pod → decide → isolate
```

Wazuh's integration framework runs any executable named `custom-*` from
`/var/ossec/integrations/` and passes it positional arguments. The provided script is a small,
dependency-free Python 3 program (standard library only) that signs and forwards the alert **without
altering a single byte**, which is what makes the signature verifiable on the other side.

| Wazuh passes | Meaning |
|---|---|
| `argv[1]` | Path to a temporary file containing the alert JSON |
| `argv[2]` | Value of `<api_key>` (used as the Bearer token) |
| `argv[3]` | Value of `<hook_url>` |
| `argv[4]` | Path to a JSON file built from `<options>` (carries the HMAC secret) |

---

## 2. Prerequisites

| Component | Requirement |
|---|---|
| Kubernetes | 1.29 - 1.32 with a CNI that **enforces** `NetworkPolicy` (Calico, Cilium, Antrea). Flannel alone does not. |
| Helm | 3.x |
| Wazuh Manager | 4.7 or later, root access to the manager host |
| Python on manager | 3.9+ (bundled with Wazuh's embedded interpreter or the host) |
| Network | The Manager must reach the `kube-quarantine` Service on TCP 8080 (see [§4.3](#43-reaching-the-service-from-the-manager)) |
| Wazuh agents | Agents or sensors that produce alerts attributable to a pod (see [§9](#9-making-wazuh-alerts-point-at-the-right-pod)) |

> **Check your CNI first.** On a cluster whose CNI ignores `NetworkPolicy`, quarantine objects are
> created but traffic is **not** blocked. Verify with a throwaway pod before trusting the tool.

---

## 3. Step 1 - Generate credentials

Two independent secrets are used, so compromising one does not grant the other's power:

| Secret | Protects | Used by |
|---|---|---|
| **HMAC secret** | Authenticity of alerts (`POST /alerts/wazuh`) | Wazuh integrator → kube-quarantine |
| **API token** | Operator endpoints (list, release, policies) | Humans and tooling |

```bash
export KQ_HMAC_SECRET="$(openssl rand -hex 32)"
export KQ_API_TOKEN="$(openssl rand -hex 32)"
```

Store them in a password manager or secrets vault. You will need each of them in two places
(cluster and Wazuh Manager).

---

## 4. Step 2 - Deploy kube-quarantine

### 4.1 Create the Secret

The chart consumes an **existing** Secret so credentials never appear in Helm values or release
history.

```bash
kubectl create namespace kube-quarantine-system

kubectl -n kube-quarantine-system create secret generic kube-quarantine-secrets \
  --from-literal=WAZUH_HMAC_SECRET="$KQ_HMAC_SECRET" \
  --from-literal=API_BEARER_TOKEN="$KQ_API_TOKEN"
```

The key names are configurable through `auth.hmacPrimaryKey`, `auth.apiTokenKey` and
`auth.hmacSecondaryKey` in `values.yaml`.

> **Never run without real secrets.** If the environment variables are unset, the binary falls
> back to development placeholder values so local runs work. Always provision the Secret in any
> shared environment.

### 4.2 Install the chart

```bash
helm install kube-quarantine ./charts/kube-quarantine \
  --namespace kube-quarantine-system \
  --set config.dryRun=true \
  --set 'config.podCidrs={10.244.0.0/16,10.96.0.0/12}' \
  --set config.collectorEgress.enabled=true \
  --set config.collectorEgress.cidr=10.20.0.15/32 \
  --set config.collectorEgress.port=1514
```

**Start in dry-run.** With `config.dryRun=true` every decision is evaluated, persisted and audited,
but the effective action is forced to `audit_only`: nothing is isolated. Watch real alerts for a
few days, review `GET /api/v1/incidents`, then switch it off:

```bash
helm upgrade kube-quarantine ./charts/kube-quarantine \
  --namespace kube-quarantine-system --reuse-values --set config.dryRun=false
```

Key values to review:

| Value | Default | Why it matters |
|---|---|---|
| `config.podCidrs` | `10.244.0.0/16`, `10.96.0.0/12` | Used to decide whether an IP in an alert is a pod IP. **Set to your cluster's real pod CIDR.** |
| `config.collectorEgress.*` | disabled | Lets quarantined pods keep talking to Wazuh so they stay observable. Use `cidr` for an external manager, `namespace` for an in-cluster one. |
| `config.dedupWindowSeconds` | `300` | Alert deduplication bucket. |
| `config.maxConcurrentK8sOps` | `8` | Bound on parallel remediations. |
| `playbooks.inlineYaml` | 4 default rules | Your remediation policy. See [playbooks.md](playbooks.md). |
| `persistence.size` | `2Gi` | SQLite incident database and forensic bundles. |
| `networkPolicy.allowedIngressNamespaces` | `[]` | Restrict who may call the API. |
| `serviceMonitor.enabled` | `false` | Enable if you run the Prometheus Operator. |

### 4.3 Reaching the Service from the Manager

The integrator POSTs to a URL. Choose the option matching where the Manager lives:

| Manager location | `hook_url` | Setup |
|---|---|---|
| **In the same cluster** | `http://kube-quarantine.kube-quarantine-system.svc.cluster.local:8080/api/v1/alerts/wazuh` | Nothing extra. Add the Wazuh namespace to `networkPolicy.allowedIngressNamespaces`. |
| **Outside the cluster** | `https://kq.example.com/api/v1/alerts/wazuh` | Expose through an Ingress or internal LoadBalancer **with TLS**, and restrict the source to the Manager's IP. |

> The service itself speaks plain HTTP. For anything crossing a network boundary, terminate TLS at
> an Ingress or service mesh.

### 4.4 Verify the deployment

```bash
kubectl -n kube-quarantine-system rollout status deploy/kube-quarantine
kubectl -n kube-quarantine-system port-forward svc/kube-quarantine 8080:8080 &

curl -s localhost:8080/healthz      # {"status":"ok",...}
curl -s localhost:8080/readyz       # {"status":"ready","sqlite":"ok","kubernetes":"ok"}
```

`/readyz` proves the pod can reach both its database and the Kubernetes API (including the RBAC
needed to list `NetworkPolicy` objects).

---

## 5. Step 3 - Install the integrator on the Wazuh Manager

On the **Wazuh Manager host**:

```bash
sudo install -o root -g wazuh -m 750 \
  deploy/wazuh-integration/custom-kube-quarantine.py \
  /var/ossec/integrations/custom-kube-quarantine.py
```

Requirements enforced by Wazuh: the file name must start with `custom-`, be owned by
`root:wazuh`, and be executable by the `wazuh` group.

The script resolves the HMAC secret from the first available source:

| Priority | Source | Notes |
|---|---|---|
| 1 | Environment variable `KQ_WAZUH_HMAC_SECRET` (or `WAZUH_HMAC_SECRET`) | Preferred when the manager runs under a secrets-aware supervisor |
| 2 | `"hmac_secret"` in the `<options>` JSON | Convenient, but the secret lives in `ossec.conf` |
| 3 | File `/var/ossec/etc/kube-quarantine-hmac.key` | Recommended for plain hosts |

Recommended for plain hosts (secret kept out of `ossec.conf`):

```bash
echo -n "$KQ_HMAC_SECRET" | sudo tee /var/ossec/etc/kube-quarantine-hmac.key >/dev/null
sudo chown root:wazuh /var/ossec/etc/kube-quarantine-hmac.key
sudo chmod 640        /var/ossec/etc/kube-quarantine-hmac.key
```

---

## 6. Step 4 - Configure `ossec.conf`

Add this block inside `<ossec_config>` in `/var/ossec/etc/ossec.conf` (ready to copy from
`deploy/wazuh-integration/ossec-snippet.xml`):

```xml
<integration>
  <name>custom-kube-quarantine.py</name>
  <hook_url>http://kube-quarantine.kube-quarantine-system.svc.cluster.local:8080/api/v1/alerts/wazuh</hook_url>
  <api_key>YOUR_KQ_API_TOKEN</api_key>
  <level>7</level>
  <alert_format>json</alert_format>
</integration>
```

If you use the key file from step 3, you do not need an `<options>` element. Otherwise add:
`<options>{"hmac_secret": "YOUR_KQ_HMAC_SECRET"}</options>`.

| Element | Purpose |
|---|---|
| `name` | Script filename in `/var/ossec/integrations/` |
| `hook_url` | kube-quarantine ingestion URL |
| `api_key` | Sent as `Authorization: Bearer …` |
| `level` | **Minimum** rule level forwarded. Keep it ≤ the lowest level your playbooks care about (default playbooks start at 8). |
| `alert_format` | Must be `json` |

Optional filters (standard Wazuh syntax) narrow what is forwarded: `<rule_id>`, `<group>`,
`<event_location>`. See [§10](#10-choosing-which-alerts-trigger-the-integration).

---

## 7. Step 5 - Restart and verify

```bash
sudo systemctl restart wazuh-manager
sudo tail -f /var/ossec/logs/integrations.log
```

A successful delivery looks like:

```text
2026-12-11T19:01:41Z custom-kube-quarantine[4182] INFO: Delivered alert (request_id=8f1c…) -> HTTP 201: {"incident_id":"0193…","status":"isolated",…}
```

The integrator exits non-zero for any non-2xx response and logs the server's error body, so
failures are visible in `integrations.log` and in `ossec.log`.

---

## 8. Step 6 - End-to-end test

Run this **before** relying on real alerts. It needs no Wazuh at all, so it also isolates network
problems from integration problems.

### 8.1 Deploy a victim workload

```bash
kubectl apply -f deploy/demo-scenarios/vulnerable-app.yaml
kubectl -n demo-workload get pods -o wide
```

The Deployment creates pods with generated names (`checkout-api-<hash>-<id>`), while the sample
alerts name a pod `checkout-api`. Point the alert at a real pod:

```bash
POD="$(kubectl -n demo-workload get pod -l app=checkout-api -o jsonpath='{.items[0].metadata.name}')"

jq --arg p "$POD" '.agent.name = $p | .data.kubernetes.pod_name = $p' \
  deploy/demo-scenarios/alert-reverse-shell.json > /tmp/alert.json
```

### 8.2 Send a signed alert

Sign the **exact bytes** you send:

```bash
SIG="sha256=$(openssl dgst -sha256 -hmac "$KQ_HMAC_SECRET" -hex < /tmp/alert.json | awk '{print $NF}')"

curl -sS -X POST http://localhost:8080/api/v1/alerts/wazuh \
  -H "Content-Type: application/json" \
  -H "X-Wazuh-Signature: $SIG" \
  -H "X-Request-Id: $(uuidgen)" \
  --data-binary @/tmp/alert.json | jq
```

> Use `--data-binary`, not `-d`. `-d` strips newlines, changes the bytes, and breaks the signature.

Expected response (`201 Created`; the incident id is generated):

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

This works because the alert is level 14 and the default playbooks map it to
`forensic_snapshot_and_isolate`. The level 10 SSH brute-force sample
(`alert-ssh-bruteforce.json`) is recorded as `audit_only` by design. If you started in dry-run
([§4.2](#42-install-the-chart)), every alert returns `audit_only`; switch dry-run off for this test.

### 8.3 Confirm containment

```bash
kubectl -n demo-workload get networkpolicy
kubectl -n demo-workload get pod "$POD" --show-labels      # quarantine.security/status=isolated

# Outbound traffic should now fail:
kubectl -n demo-workload exec "$POD" -- wget -T3 -qO- http://example.com     # times out
```

### 8.4 Inspect and release

```bash
curl -s -H "Authorization: Bearer $KQ_API_TOKEN" \
  localhost:8080/api/v1/incidents | jq '.items[] | {id,status,pod_name,severity}'

curl -s -X POST -H "Authorization: Bearer $KQ_API_TOKEN" -H 'Content-Type: application/json' \
  -d '{"operator":"jdoe","reason":"validated false positive in test"}' \
  localhost:8080/api/v1/incidents/<INCIDENT_ID>/release | jq .status      # "released"
```

Re-sending the same alert within the dedup window returns `202 Accepted` with
`"deduplicated": true` and no new Kubernetes objects.

---

## 9. Making Wazuh alerts point at the right pod

`kube-quarantine` can only quarantine what it can **identify**. It tries four strategies in order
(first success wins; multiple matches abort):

| # | Strategy | What your alert must contain |
|---|---|---|
| 1 | Kubernetes metadata | `data.kubernetes.pod_name` and `data.kubernetes.namespace_name` (best, unambiguous) |
| 2 | Container ID | A container id, or a cgroup / path containing the 64-hex container id (`data.cgroup`, `data.process.cgroup`, `syscheck.path`) |
| 3 | Agent hostname | `agent.name` equal to the pod name (pod-level agents, or a DaemonSet agent named after the pod) |
| 4 | Pod IP | `agent.ip`, `data.srcip` or `data.dstip` falling inside `config.podCidrs` |

Recommendations, from most to least reliable:

1. **Enrich alerts with Kubernetes metadata** (custom decoders/rules, or the Wazuh Kubernetes
   integration) so strategy 1 applies.
2. **Run the Wazuh agent as a sidecar or in-pod** so `agent.name` is the pod name.
3. **Rely on container ids** for node-level agents; auditd/FIM events usually carry the cgroup.
4. Use IP matching as a last resort: pod IPs are reused, and two pods can briefly match.

Host-network pods are never targeted (a `NetworkPolicy` cannot isolate them).

### Mapping Wazuh levels to actions

With the default playbooks:

| Wazuh level | Typical meaning | Default action |
|---|---|---|
| 8-11 | Suspicious activity | `audit_only` (recorded, no change) |
| 12-13 | High severity | `network_isolate`, 2 h TTL |
| 14 | Critical (e.g. reverse shell) | `forensic_snapshot_and_isolate`, 4 h TTL |
| 15+ with group `attack`, `rootkit` or `docker` | Container escape / rootkit | `terminate_and_rollout`, 4 h TTL |

Tune these in [playbooks.md](playbooks.md).

---

## 10. Choosing which alerts trigger the integration

Forwarding every alert is wasteful and noisy. Combine Wazuh-side filtering with playbook-side
matching.

```xml
<!-- Only container / Kubernetes related alert groups, level 10 and above -->
<integration>
  <name>custom-kube-quarantine.py</name>
  <hook_url>…</hook_url>
  <api_key>…</api_key>
  <level>10</level>
  <group>docker,kubernetes,attack,rootkit</group>
  <alert_format>json</alert_format>
</integration>
```

```xml
<!-- Or: specific custom rules only -->
<integration>
  <name>custom-kube-quarantine.py</name>
  <hook_url>…</hook_url>
  <api_key>…</api_key>
  <rule_id>100140,100141,100150</rule_id>
  <alert_format>json</alert_format>
</integration>
```

An alert that reaches kube-quarantine but matches **no** playbook rule is still recorded as an
`audit_only` incident, which is useful for tuning.

---

## 11. Rotating secrets without downtime

The server accepts **two** HMAC secrets at once, so rotation never drops alerts.

```text
 1. Generate NEW secret
 2. Cluster:  add NEW as the secondary key      (server accepts OLD and NEW)
 3. Manager:  switch the integrator to NEW
 4. Cluster:  promote NEW to primary, remove OLD
```

```bash
NEW="$(openssl rand -hex 32)"

# 1-2: accept both
kubectl -n kube-quarantine-system patch secret kube-quarantine-secrets --type merge \
  -p "{\"stringData\":{\"WAZUH_HMAC_SECRET_SECONDARY\":\"$NEW\"}}"
kubectl -n kube-quarantine-system rollout restart deploy/kube-quarantine

# 3: update /var/ossec/etc/kube-quarantine-hmac.key on the Manager, restart wazuh-manager

# 4: make NEW primary, drop the secondary
kubectl -n kube-quarantine-system patch secret kube-quarantine-secrets --type merge \
  -p "{\"stringData\":{\"WAZUH_HMAC_SECRET\":\"$NEW\",\"WAZUH_HMAC_SECRET_SECONDARY\":\"\"}}"
kubectl -n kube-quarantine-system rollout restart deploy/kube-quarantine
```

Rotate the API token the same way, but it changes in one step: update the Secret, restart, update
`<api_key>` and your operator tooling.

---

## 12. Troubleshooting

Start with the integrator log on the Manager and the problem body returned by the API.

| Symptom (`integrations.log`) | Cause | Fix |
|---|---|---|
| `Missing HMAC secret …` | No secret found by the script | Provide the key file, env var or `<options>` (step 3) |
| `Network error posting alert … Connection refused / timed out` | Manager cannot reach the service | Check Service, Ingress, firewall, and `networkPolicy.allowedIngressNamespaces` |
| `rejected alert with HTTP 401` | Signature mismatch | Secrets differ between Manager and cluster; or something modified the body between signing and sending |
| `HTTP 400 … invalid Wazuh alert payload` | Missing `rule` or `agent`, or malformed JSON/timestamp | Check `<alert_format>json</alert_format>` |
| `HTTP 404 … target pod not found` | Alert could not be mapped to a running pod | Enrich alerts with Kubernetes metadata ([§9](#9-making-wazuh-alerts-point-at-the-right-pod)); the pod may already be gone |
| `HTTP 409 … ambiguous pod match` | Several pods matched (typically by IP or hostname) | Provide `pod_name` + `namespace_name`; this is deliberate fail-safe behaviour |
| `HTTP 502 … Kubernetes API Error` | API server error after retries | Check the controller's RBAC and API server health; the incident is recorded as `failed` and rolled back |
| `HTTP 413` | Payload larger than 1 MiB | Reduce alert size (`full_log`) |
| No log line at all | Integration not triggered | Level/group filters too strict, `ossec.conf` XML invalid, or manager not restarted. Check `/var/ossec/logs/ossec.log` |

| Symptom (cluster) | Cause | Fix |
|---|---|---|
| `201` but traffic is **not** blocked | CNI does not enforce `NetworkPolicy` | Use Calico/Cilium/Antrea |
| Incident is `audit_only` though a rule should match | Protected namespace, `quarantine.security/exempt=true` label, dry-run, or open circuit breaker | Compare the incident's `action` with the matched rule's configured action (`GET /api/v1/policies`), then check namespace, pod labels, dry-run and recent isolation volume |
| `/readyz` is `503` | DB not writable or Kubernetes API/RBAC problem | Check the PVC, `kubectl logs`, and ClusterRole |
| Pod restarts with a playbook error | Invalid YAML in `playbooks.inlineYaml` | Validate first: `POST /api/v1/policies/validate` |

Increase verbosity with `--set config.logLevel=debug` (structured JSON logs).

---

## 13. Uninstall

```bash
helm uninstall kube-quarantine -n kube-quarantine-system

# Remove any quarantine objects that are still active:
kubectl delete networkpolicy -A -l app.kubernetes.io/managed-by=kube-quarantine
kubectl get pods -A -l quarantine.security/status=isolated

sudo rm /var/ossec/integrations/custom-kube-quarantine.py
# then remove the <integration> block from ossec.conf and restart wazuh-manager
```

Pods keep their `quarantine.security/*` labels until released through the API, or relabelled
manually, so release active incidents first if you want a clean state.

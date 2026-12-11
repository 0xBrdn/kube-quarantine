// SPDX-License-Identifier: Apache-2.0
#![allow(clippy::disallowed_methods)]

mod common;

use common::mock_k8s::{MockK8sClient, sample_pod};
use jiff::Timestamp;
use kube_quarantine::{
    domain::{
        action::{EgressRule, TransportProtocol},
        ids::{IncidentId, NamespaceName, PodName},
    },
    error::K8sError,
    k8s::{
        evictor::evict_pod_safely,
        forensics::collect_forensic_bundle,
        isolator::{
            CollectorEgressTarget, IsolationSpec, LABEL_INCIDENT_ID, LABEL_POD_UID, LABEL_STATUS,
            apply_isolation_policy, remove_isolation_policy,
        },
        labels::{
            ANNOTATION_RELEASED_BY, QuarantineLabelSpec, apply_quarantine_labels,
            clear_quarantine_labels,
        },
        resolver::{resolve_from_candidates, resolve_target_pod},
    },
    wazuh::extractor::{ExtractionStrategy, TargetCandidate},
};
use std::{error::Error, net::IpAddr};

#[tokio::test]
async fn resolves_pod_by_container_id_and_ip_ignoring_host_network() -> Result<(), Box<dyn Error>> {
    let client = MockK8sClient::new();
    let cid = "0123456789abcdef0123456789abcdef";
    client.insert_pod(sample_pod(
        "prod",
        "payments-7d9f-abcde",
        "uid-pay-1",
        "10.244.1.25",
        &format!("containerd://{cid}"),
        Some(("ReplicaSet", "payments-7d9f", "rs-uid-1")),
    ));

    let mut host_pod = sample_pod(
        "prod",
        "node-exporter-xyz",
        "uid-host-1",
        "10.244.1.25",
        "containerd://ffffffffffffffffffffffffffffffff",
        None,
    );
    if let Some(ref mut spec) = host_pod.spec {
        spec.host_network = Some(true);
    }
    client.insert_pod(host_pod);

    let candidates = vec![
        TargetCandidate {
            strategy: ExtractionStrategy::ContainerId,
            pod_name: None,
            namespace: None,
            container_id: Some(cid.to_owned()),
            pod_ip: None,
        },
        TargetCandidate {
            strategy: ExtractionStrategy::PodCidrIp,
            pod_name: None,
            namespace: None,
            container_id: None,
            pod_ip: Some("10.244.1.25".parse::<IpAddr>()?),
        },
    ];

    let resolved = resolve_from_candidates(&client, &candidates).await?;
    assert_eq!(resolved.pod_name.as_str(), "payments-7d9f-abcde");
    assert_eq!(
        resolved.owner.as_ref().map(|o| o.kind.as_str()),
        Some("ReplicaSet")
    );
    Ok(())
}

#[tokio::test]
async fn applies_and_removes_network_policy_idempotently() -> Result<(), Box<dyn Error>> {
    let client = MockK8sClient::new();
    let ns = NamespaceName::new("prod")?;
    let pod_name = PodName::new("api-server-1")?;
    let incident_id = IncidentId::new();
    let collector = CollectorEgressTarget {
        cidr: Some("10.96.50.10/32".to_owned()),
        namespace: None,
        port: 1514,
        protocol: "TCP".to_owned(),
    };
    let extra = [EgressRule {
        cidr: "10.96.60.0/24".to_owned(),
        port: 443,
        protocol: TransportProtocol::Tcp,
        description: None,
    }];
    let spec = IsolationSpec {
        incident_id: &incident_id,
        namespace: &ns,
        pod_name: &pod_name,
        pod_uid: Some("uid-api-1"),
        collector: Some(&collector),
        extra_egress: &extra,
    };

    let policy_name = apply_isolation_policy(&client, &spec).await?;
    apply_isolation_policy(&client, &spec).await?;
    assert_eq!(client.network_policy_count(), 1);

    assert!(remove_isolation_policy(&client, &ns, &policy_name).await?);
    assert!(!remove_isolation_policy(&client, &ns, &policy_name).await?);
    Ok(())
}

#[tokio::test]
async fn applies_and_clears_pod_quarantine_labels() -> Result<(), Box<dyn Error>> {
    let client = MockK8sClient::new();
    let ns = NamespaceName::new("prod")?;
    let pod_name = PodName::new("api-server-1")?;
    client.insert_pod(sample_pod(
        "prod",
        "api-server-1",
        "uid-api-1",
        "10.244.2.10",
        "containerd://aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
        None,
    ));

    let incident_id = IncidentId::new();
    let label_spec = QuarantineLabelSpec {
        incident_id: &incident_id,
        pod_uid: Some("uid-api-1"),
        policy_name: "critical-reverse-shell",
        isolated_at_rfc3339: "2026-12-11T09:00:00Z",
    };
    let patched = apply_quarantine_labels(&client, &ns, &pod_name, &label_spec).await?;
    let labels = patched.metadata.labels.unwrap_or_default();
    assert_eq!(
        labels.get(LABEL_STATUS).map(String::as_str),
        Some("isolated")
    );
    assert_eq!(
        labels.get(LABEL_POD_UID).map(String::as_str),
        Some("uid-api-1")
    );

    let released = clear_quarantine_labels(&client, &ns, &pod_name, "soc-admin")
        .await?
        .ok_or("pod missing")?;
    let after_labels = released.metadata.labels.unwrap_or_default();
    assert!(!after_labels.contains_key(LABEL_STATUS));
    assert!(!after_labels.contains_key(LABEL_INCIDENT_ID));
    assert_eq!(
        released
            .metadata
            .annotations
            .unwrap_or_default()
            .get(ANNOTATION_RELEASED_BY)
            .map(String::as_str),
        Some("soc-admin")
    );
    Ok(())
}

#[tokio::test]
async fn captures_hashed_forensics_and_enforces_sibling_ready_guard_on_eviction()
-> Result<(), Box<dyn Error>> {
    let client = MockK8sClient::new();
    client.insert_pod(sample_pod(
        "prod",
        "worker-0",
        "uid-w0",
        "10.244.3.1",
        "containerd://11111111111111111111111111111111",
        Some(("StatefulSet", "worker", "sts-uid-1")),
    ));
    client.set_container_log("prod", "worker-0", "app", "reverse shell spawned");
    client.push_event("prod", "worker-0", "Started", "Started container app");

    let candidate = TargetCandidate {
        strategy: ExtractionStrategy::KubernetesMetadata,
        pod_name: Some(PodName::new("worker-0")?),
        namespace: Some(NamespaceName::new("prod")?),
        container_id: None,
        pod_ip: None,
    };
    let resolved = resolve_target_pod(&client, &candidate).await?;

    let bundle = collect_forensic_bundle(&client, &resolved, 500, Timestamp::now()).await?;
    assert_eq!(bundle.container_logs.len(), 1);
    assert_eq!(bundle.container_logs[0].logs, "reverse shell spawned");
    assert_eq!(bundle.sha256_digest.len(), 64);

    let err = evict_pod_safely(&client, &resolved).await;
    assert!(matches!(err, Err(K8sError::UnsafeEviction { .. })));

    client.insert_pod(sample_pod(
        "prod",
        "worker-1",
        "uid-w1",
        "10.244.3.2",
        "containerd://22222222222222222222222222222222",
        Some(("StatefulSet", "worker", "sts-uid-1")),
    ));
    evict_pod_safely(&client, &resolved).await?;
    assert_eq!(
        client.evicted_pods(),
        vec![("prod".to_owned(), "worker-0".to_owned())]
    );
    Ok(())
}

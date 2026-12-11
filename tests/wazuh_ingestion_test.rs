// SPDX-License-Identifier: Apache-2.0

use kube_quarantine::{
    domain::{
        alert::Severity,
        ids::{NamespaceName, PodName},
    },
    wazuh::{
        extractor::{DEFAULT_POD_CIDRS, ExtractionStrategy, extract_target_candidates},
        parser::parse_wazuh_alert,
        signature::HmacVerifier,
    },
};
use std::{error::Error, net::IpAddr};

struct WazuhFixture {
    name: &'static str,
    json: &'static str,
    expected_severity: Severity,
    expected_strategy: Option<ExtractionStrategy>,
    expected_pod: Option<&'static str>,
    expected_namespace: Option<&'static str>,
    expected_container_prefix: Option<&'static str>,
    expected_ip: Option<&'static str>,
}

const FIXTURES: &[WazuhFixture] = &[
    WazuhFixture {
        name: "01_k8s_enriched_reverse_shell",
        json: r#"{"id":"1765401001.1001","timestamp":"2026-12-11T08:00:01Z","rule":{"id":"100042","level":14,"description":"Bash reverse shell spawned inside container","groups":["attack","containers"],"mitre":{"id":["T1059.004"]}},"agent":{"id":"010","name":"worker-node-01","ip":"10.0.1.10"},"data":{"dstip":"198.51.100.77","dstport":4444,"kubernetes":{"pod_name":"checkout-api-7d9f8c-k9p2m","namespace_name":"prod","pod_ip":"10.244.2.31"}}}"#,
        expected_severity: Severity::Critical,
        expected_strategy: Some(ExtractionStrategy::KubernetesMetadata),
        expected_pod: Some("checkout-api-7d9f8c-k9p2m"),
        expected_namespace: Some("prod"),
        expected_container_prefix: None,
        expected_ip: Some("10.244.2.31"),
    },
    WazuhFixture {
        name: "02_containerd_runtime_escape",
        json: r#"{"id":"1765401002.1002","timestamp":"2026-12-11T08:00:02Z","rule":{"id":"87901","level":15,"description":"Privileged container namespace escape attempt","groups":["docker","attack"],"mitre":{"id":"T1611"}},"agent":{"id":"011","name":"worker-node-02"},"data":{"container":{"id":"containerd://9f8e7d6c5b4a3f2e1d0c9b8a7f6e5d4c","name":"worker"}}}"#,
        expected_severity: Severity::Critical,
        expected_strategy: Some(ExtractionStrategy::ContainerId),
        expected_pod: None,
        expected_namespace: None,
        expected_container_prefix: Some("9f8e7d6c5b4a"),
        expected_ip: None,
    },
    WazuhFixture {
        name: "03_docker_socket_mount_abuse",
        json: r#"{"id":"1765401003.1003","timestamp":"2026-12-11T08:00:03Z","rule":{"id":"87905","level":13,"description":"Docker socket accessed from unprivileged container","groups":["docker"]},"agent":{"id":"012","name":"worker-node-03"},"data":{"docker":{"id":"docker://a1b2c3d4e5f60718293a4b5c6d7e8f90","name":"sidecar"}}}"#,
        expected_severity: Severity::High,
        expected_strategy: Some(ExtractionStrategy::ContainerId),
        expected_pod: None,
        expected_namespace: None,
        expected_container_prefix: Some("a1b2c3d4e5f6"),
        expected_ip: None,
    },
    WazuhFixture {
        name: "04_syscheck_cgroup_path_etc_passwd",
        json: r#"{"id":"1765401004.1004","timestamp":"2026-12-11T08:00:04Z","rule":{"id":"550","level":12,"description":"Integrity checksum changed on /etc/passwd","groups":["ossec","syscheck"],"mitre":{"id":["T1098"]}},"agent":{"id":"013","name":"worker-node-04"},"syscheck":{"path":"/sys/fs/cgroup/kubepods/burstable/pod1234/0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef/etc/passwd"}}"#,
        expected_severity: Severity::High,
        expected_strategy: Some(ExtractionStrategy::ContainerId),
        expected_pod: None,
        expected_namespace: None,
        expected_container_prefix: Some("0123456789ab"),
        expected_ip: None,
    },
    WazuhFixture {
        name: "05_deployment_pod_hostname_ssh_bruteforce",
        json: r#"{"id":"1765401005.1005","timestamp":"2026-12-11T08:00:05Z","rule":{"id":"5712","level":10,"description":"SSHD brute force trying to get access","groups":["syslog","sshd"],"mitre":{"id":["T1110"]}},"agent":{"id":"014","name":"auth-service-6c8b9d-x7z2q","ip":"10.244.3.14"},"data":{"srcip":"203.0.113.55","srcport":"51822"}}"#,
        expected_severity: Severity::Medium,
        expected_strategy: Some(ExtractionStrategy::AgentHostname),
        expected_pod: Some("auth-service-6c8b9d-x7z2q"),
        expected_namespace: None,
        expected_container_prefix: None,
        expected_ip: None,
    },
    WazuhFixture {
        name: "06_statefulset_pod_hostname_redis_rce",
        json: r#"{"id":"1765401006.1006","timestamp":"2026-12-11T08:00:06Z","rule":{"id":"100110","level":14,"description":"Redis MODULE LOAD command execution","groups":["redis","attack"]},"agent":{"id":"015","name":"redis-cache-0","ip":"10.244.4.9"},"data":{"srcip":"198.51.100.88"}}"#,
        expected_severity: Severity::Critical,
        expected_strategy: Some(ExtractionStrategy::AgentHostname),
        expected_pod: Some("redis-cache-0"),
        expected_namespace: None,
        expected_container_prefix: None,
        expected_ip: None,
    },
    WazuhFixture {
        name: "07_pod_cidr_agent_ip_cryptominer",
        json: r#"{"id":"1765401007.1007","timestamp":"2026-12-11T08:00:07Z","rule":{"id":"100201","level":13,"description":"Outbound Stratum mining pool connection detected","groups":["ids","malware"],"mitre":{"id":["T1496"]}},"agent":{"id":"016","name":"worker-node-05","ip":"10.244.5.22"},"data":{"dstip":"198.51.100.200","dstport":3333}}"#,
        expected_severity: Severity::High,
        expected_strategy: Some(ExtractionStrategy::PodCidrIp),
        expected_pod: None,
        expected_namespace: None,
        expected_container_prefix: None,
        expected_ip: Some("10.244.5.22"),
    },
    WazuhFixture {
        name: "08_pod_cidr_dstip_lateral_movement",
        json: r#"{"id":"1765401008.1008","timestamp":"2026-12-11T08:00:08Z","rule":{"id":"100205","level":11,"description":"Internal port scan targeting pod network","groups":["ids","recon"],"mitre":{"id":["T1046"]}},"agent":{"id":"017","name":"worker-node-06"},"data":{"srcip":"203.0.113.14","dstip":"172.20.14.88","dstport":22}}"#,
        expected_severity: Severity::High,
        expected_strategy: Some(ExtractionStrategy::PodCidrIp),
        expected_pod: None,
        expected_namespace: None,
        expected_container_prefix: None,
        expected_ip: Some("172.20.14.88"),
    },
    WazuhFixture {
        name: "09_k8s_alt_keys_pod_and_namespace",
        json: r#"{"id":"1765401009.1009","timestamp":"2026-12-11T08:00:09Z","rule":{"id":"100300","level":12,"description":"Suspicious curl piped to sh inside pod","groups":["execution"]},"agent":{"id":"018","name":"ip-10-0-2-19.ec2.internal"},"data":{"kubernetes":{"pod":"billing-worker-5f4d3c-m8n1p","namespace":"finance"}}}"#,
        expected_severity: Severity::High,
        expected_strategy: Some(ExtractionStrategy::KubernetesMetadata),
        expected_pod: Some("billing-worker-5f4d3c-m8n1p"),
        expected_namespace: Some("finance"),
        expected_container_prefix: None,
        expected_ip: None,
    },
    WazuhFixture {
        name: "10_sudoers_privilege_escalation",
        json: r#"{"id":"1765401010.1010","timestamp":"2026-12-11T08:00:10Z","rule":{"id":"5402","level":12,"description":"Successful sudo to ROOT executed","groups":["syslog","sudo"]},"agent":{"id":"019","name":"reporting-job-8a7b6c-q1w2e","ip":"10.244.6.41"}}"#,
        expected_severity: Severity::High,
        expected_strategy: Some(ExtractionStrategy::AgentHostname),
        expected_pod: Some("reporting-job-8a7b6c-q1w2e"),
        expected_namespace: None,
        expected_container_prefix: None,
        expected_ip: None,
    },
    WazuhFixture {
        name: "11_waf_sqli_attack_against_pod_ip",
        json: r#"{"id":"1765401011.1011","timestamp":"2026-12-11T08:00:11Z","rule":{"id":"31103","level":10,"description":"SQL injection attempt detected","groups":["web","accesslog","attack"],"mitre":{"id":["T1190"]}},"agent":{"id":"020","name":"ingress-gateway-0","ip":"192.168.44.12"},"data":{"srcip":"198.51.100.12","dstport":8080}}"#,
        expected_severity: Severity::Medium,
        expected_strategy: Some(ExtractionStrategy::AgentHostname),
        expected_pod: Some("ingress-gateway-0"),
        expected_namespace: None,
        expected_container_prefix: None,
        expected_ip: None,
    },
    WazuhFixture {
        name: "12_dns_tunneling_c2_exfiltration",
        json: r#"{"id":"1765401012.1012","timestamp":"2026-12-11T08:00:12Z","rule":{"id":"100412","level":13,"description":"High-entropy DNS TXT queries indicating C2 tunneling","groups":["dns","exfiltration"],"mitre":{"id":["T1071.004"]}},"agent":{"id":"021","name":"worker-node-07","ip":"10.244.8.73"}}"#,
        expected_severity: Severity::High,
        expected_strategy: Some(ExtractionStrategy::PodCidrIp),
        expected_pod: None,
        expected_namespace: None,
        expected_container_prefix: None,
        expected_ip: Some("10.244.8.73"),
    },
    WazuhFixture {
        name: "13_kernel_module_load_rootkit",
        json: r#"{"id":"1765401013.1013","timestamp":"2026-12-11T08:00:13Z","rule":{"id":"100501","level":15,"description":"Unauthorized kernel module loaded via finit_module","groups":["kernel","rootkit"],"mitre":{"id":["T1547.006"]}},"agent":{"id":"022","name":"worker-node-08"},"data":{"kubernetes":{"pod_name":"media-transcoder-9c8d7e-z4x5c","namespace_name":"streaming"}}}"#,
        expected_severity: Severity::Critical,
        expected_strategy: Some(ExtractionStrategy::KubernetesMetadata),
        expected_pod: Some("media-transcoder-9c8d7e-z4x5c"),
        expected_namespace: Some("streaming"),
        expected_container_prefix: None,
        expected_ip: None,
    },
    WazuhFixture {
        name: "14_low_severity_informational_login",
        json: r#"{"id":"1765401014.1014","timestamp":"2026-12-11T08:00:14Z","rule":{"id":"5715","level":3,"description":"SSHD authentication success","groups":["syslog","sshd"]},"agent":{"id":"023","name":"bastion-helper-4b5c6d-p9o8i","ip":"10.244.9.15"}}"#,
        expected_severity: Severity::Low,
        expected_strategy: Some(ExtractionStrategy::AgentHostname),
        expected_pod: Some("bastion-helper-4b5c6d-p9o8i"),
        expected_namespace: None,
        expected_container_prefix: None,
        expected_ip: None,
    },
    WazuhFixture {
        name: "15_cgroup_field_binary_drop_tmp",
        json: r#"{"id":"1765401015.1015","timestamp":"2026-12-11T08:00:15Z","rule":{"id":"100610","level":12,"description":"Executable dropped and invoked from /tmp","groups":["malware"]},"agent":{"id":"024","name":"worker-node-09"},"data":{"cgroup":"/kubepods.slice/kubepods-besteffort.slice/cri-containerd-fedcba9876543210fedcba9876543210fedcba9876543210fedcba9876543210.scope"}}"#,
        expected_severity: Severity::High,
        expected_strategy: Some(ExtractionStrategy::ContainerId),
        expected_pod: None,
        expected_namespace: None,
        expected_container_prefix: Some("fedcba987654"),
        expected_ip: None,
    },
    WazuhFixture {
        name: "16_external_host_without_k8s_target",
        json: r#"{"id":"1765401016.1016","timestamp":"2026-12-11T08:00:16Z","rule":{"id":"5710","level":8,"description":"Attempt to login using a non-existent user","groups":["syslog","sshd"]},"agent":{"id":"025","name":"edge-firewall-gateway","ip":"203.0.113.250"},"data":{"srcip":"198.51.100.91"}}"#,
        expected_severity: Severity::Medium,
        expected_strategy: None,
        expected_pod: None,
        expected_namespace: None,
        expected_container_prefix: None,
        expected_ip: None,
    },
];

#[test]
fn verifies_and_extracts_all_sixteen_real_wazuh_fixtures() -> Result<(), Box<dyn Error>> {
    let verifier = HmacVerifier::new(b"integration-test-webhook-secret", None)?;
    assert!(FIXTURES.len() >= 15);

    for fixture in FIXTURES {
        verify_fixture(&verifier, fixture)?;
    }

    Ok(())
}

fn verify_fixture(verifier: &HmacVerifier, fixture: &WazuhFixture) -> Result<(), Box<dyn Error>> {
    let raw_bytes = fixture.json.as_bytes();
    let signature = verifier.sign(raw_bytes);
    verifier.verify(&signature, raw_bytes)?;

    let alert = parse_wazuh_alert(raw_bytes)?;
    assert_eq!(
        alert.severity, fixture.expected_severity,
        "severity mismatch for fixture {}",
        fixture.name
    );

    let candidates = extract_target_candidates(&alert, DEFAULT_POD_CIDRS);
    assert_eq!(
        candidates.first().map(|c| c.strategy),
        fixture.expected_strategy,
        "primary strategy mismatch for fixture {}",
        fixture.name
    );

    if let Some(first) = candidates.first() {
        assert_candidate_fields(first, fixture)?;
    }

    Ok(())
}

fn assert_candidate_fields(
    candidate: &kube_quarantine::wazuh::extractor::TargetCandidate,
    fixture: &WazuhFixture,
) -> Result<(), Box<dyn Error>> {
    assert_eq!(
        candidate.pod_name.as_ref().map(PodName::as_str),
        fixture.expected_pod,
        "pod mismatch for fixture {}",
        fixture.name
    );
    assert_eq!(
        candidate.namespace.as_ref().map(NamespaceName::as_str),
        fixture.expected_namespace,
        "namespace mismatch for fixture {}",
        fixture.name
    );
    if let Some(prefix) = fixture.expected_container_prefix {
        let cid = candidate.container_id.as_deref().unwrap_or_default();
        assert!(
            cid.starts_with(prefix),
            "container prefix mismatch for fixture {}: got {cid}",
            fixture.name
        );
    }
    if let Some(expected_ip) = fixture.expected_ip {
        assert_eq!(
            candidate.pod_ip,
            Some(expected_ip.parse::<IpAddr>()?),
            "pod IP mismatch for fixture {}",
            fixture.name
        );
    }
    Ok(())
}

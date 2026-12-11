// SPDX-License-Identifier: Apache-2.0

use crate::{
    domain::{
        alert::{ContainerContext, NetworkEndpoint, SecurityAlert, Severity},
        ids::{AgentId, NamespaceName, PodName, RuleId},
    },
    error::DomainError,
};
use jiff::{Timestamp, fmt::temporal::DateTimeParser};
use serde::Deserialize;
use serde_json::Value;
use std::net::IpAddr;
use thiserror::Error;

static TIMESTAMP_PARSER: DateTimeParser = DateTimeParser::new();

#[derive(Debug, Error, Clone, PartialEq, Eq)]
pub enum ParseError {
    #[error("invalid JSON payload: {0}")]
    InvalidJson(String),
    #[error("missing required field '{0}' in Wazuh alert")]
    MissingField(&'static str),
    #[error("invalid timestamp '{value}': {reason}")]
    InvalidTimestamp { value: String, reason: String },
    #[error(transparent)]
    Domain(#[from] DomainError),
}

#[derive(Debug, Deserialize)]
struct RawWazuhAlert {
    #[serde(default)]
    id: Option<StringOrNumber>,
    #[serde(default)]
    timestamp: Option<StringOrNumber>,
    rule: Option<RawRule>,
    agent: Option<RawAgent>,
    #[serde(default)]
    data: Option<Value>,
}

#[derive(Debug, Deserialize)]
struct RawRule {
    id: Option<StringOrNumber>,
    #[serde(default)]
    level: u8,
    #[serde(default)]
    description: Option<String>,
    #[serde(default)]
    groups: Vec<String>,
    #[serde(default)]
    mitre: Option<RawMitre>,
}

#[derive(Debug, Deserialize)]
struct RawMitre {
    #[serde(default)]
    id: Option<StringOrVec>,
}

#[derive(Debug, Deserialize)]
struct RawAgent {
    id: Option<StringOrNumber>,
    #[serde(default)]
    name: Option<String>,
    #[serde(default)]
    ip: Option<String>,
}

#[derive(Debug, Deserialize)]
#[serde(untagged)]
enum StringOrNumber {
    Str(String),
    Int(i64),
    Uint(u64),
}

impl StringOrNumber {
    fn into_trimmed_string(self) -> String {
        match self {
            Self::Str(s) => s.trim().to_owned(),
            Self::Int(i) => i.to_string(),
            Self::Uint(u) => u.to_string(),
        }
    }
}

#[derive(Debug, Deserialize)]
#[serde(untagged)]
enum StringOrVec {
    One(String),
    Many(Vec<String>),
}

impl StringOrVec {
    fn into_vec(self) -> Vec<String> {
        match self {
            Self::One(s) => {
                let trimmed = s.trim();
                if trimmed.is_empty() {
                    Vec::new()
                } else {
                    vec![trimmed.to_owned()]
                }
            }
            Self::Many(items) => items
                .into_iter()
                .map(|item| item.trim().to_owned())
                .filter(|item| !item.is_empty())
                .collect(),
        }
    }
}

struct NormalizedRule {
    id: RuleId,
    level: u8,
    description: String,
    groups: Vec<String>,
    mitre_ids: Vec<String>,
}

struct NormalizedAgent {
    id: AgentId,
    name: String,
    host_ip: Option<IpAddr>,
}

/// Parses a raw Wazuh JSON alert payload into a canonical [`SecurityAlert`].
///
/// # Errors
///
/// Returns [`ParseError::InvalidJson`] if `raw_bytes` is not valid JSON,
/// [`ParseError::MissingField`] if mandatory `rule` or `agent` identifiers are absent,
/// [`ParseError::InvalidTimestamp`] if `timestamp` is present but unparseable, or
/// [`ParseError::Domain`] if identifiers violate domain constraints.
pub fn parse_wazuh_alert(raw_bytes: &[u8]) -> Result<SecurityAlert, ParseError> {
    let raw_payload: Value = serde_json::from_slice(raw_bytes)
        .map_err(|err| ParseError::InvalidJson(err.to_string()))?;

    let envelope: RawWazuhAlert = serde_json::from_value(raw_payload.clone())
        .map_err(|err| ParseError::InvalidJson(err.to_string()))?;

    let rule = normalize_rule(envelope.rule.ok_or(ParseError::MissingField("rule"))?)?;
    let agent = normalize_agent(envelope.agent.ok_or(ParseError::MissingField("agent"))?)?;

    let observed_at = match envelope.timestamp {
        Some(ts) => parse_wazuh_timestamp(ts)?,
        None => Timestamp::now(),
    };

    let source_alert_id = envelope
        .id
        .map(StringOrNumber::into_trimmed_string)
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| format!("{}:{}", agent.id, observed_at.as_second()));

    let data_ref = envelope.data.as_ref();

    Ok(SecurityAlert {
        source_alert_id,
        observed_at,
        severity: Severity::from_wazuh_level(rule.level),
        rule_id: rule.id,
        rule_level: rule.level,
        rule_description: rule.description,
        rule_groups: rule.groups,
        mitre_ids: rule.mitre_ids,
        agent_id: agent.id,
        agent_name: agent.name,
        agent_ip: agent.host_ip,
        src: extract_endpoint(data_ref, "srcip", "srcport"),
        dst: extract_endpoint(data_ref, "dstip", "dstport"),
        container: extract_initial_container_context(data_ref),
        raw_payload,
    })
}

fn normalize_rule(raw: RawRule) -> Result<NormalizedRule, ParseError> {
    let raw_id = raw
        .id
        .map(StringOrNumber::into_trimmed_string)
        .filter(|s| !s.is_empty())
        .ok_or(ParseError::MissingField("rule.id"))?;
    let id = RuleId::new(raw_id)?;

    let description = raw
        .description
        .map(|d| d.trim().to_owned())
        .filter(|d| !d.is_empty())
        .unwrap_or_else(|| format!("Wazuh rule {id}"));

    let groups = raw
        .groups
        .into_iter()
        .map(|g| g.trim().to_owned())
        .filter(|g| !g.is_empty())
        .collect();

    let mitre_ids = raw
        .mitre
        .and_then(|m| m.id)
        .map(StringOrVec::into_vec)
        .unwrap_or_default();

    Ok(NormalizedRule {
        id,
        level: raw.level,
        description,
        groups,
        mitre_ids,
    })
}

fn normalize_agent(raw: RawAgent) -> Result<NormalizedAgent, ParseError> {
    let raw_id = raw
        .id
        .map(StringOrNumber::into_trimmed_string)
        .filter(|s| !s.is_empty())
        .ok_or(ParseError::MissingField("agent.id"))?;
    let id = AgentId::new(raw_id)?;

    let name = raw
        .name
        .map(|s| s.trim().to_owned())
        .filter(|s| !s.is_empty())
        .ok_or(ParseError::MissingField("agent.name"))?;

    let host_ip = raw
        .ip
        .as_deref()
        .and_then(|ip| ip.trim().parse::<IpAddr>().ok());

    Ok(NormalizedAgent { id, name, host_ip })
}

fn parse_wazuh_timestamp(raw: StringOrNumber) -> Result<Timestamp, ParseError> {
    match raw {
        StringOrNumber::Int(secs) => {
            Timestamp::from_second(secs).map_err(|err| ParseError::InvalidTimestamp {
                value: secs.to_string(),
                reason: err.to_string(),
            })
        }
        StringOrNumber::Uint(secs) => {
            let secs_i64 = i64::try_from(secs).map_err(|err| ParseError::InvalidTimestamp {
                value: secs.to_string(),
                reason: err.to_string(),
            })?;
            Timestamp::from_second(secs_i64).map_err(|err| ParseError::InvalidTimestamp {
                value: secs.to_string(),
                reason: err.to_string(),
            })
        }
        StringOrNumber::Str(s) => parse_timestamp_str(s.trim()),
    }
}

fn parse_timestamp_str(trimmed: &str) -> Result<Timestamp, ParseError> {
    if trimmed.is_empty() {
        return Ok(Timestamp::now());
    }
    if let Ok(epoch_secs) = trimmed.parse::<i64>() {
        return Timestamp::from_second(epoch_secs).map_err(|err| ParseError::InvalidTimestamp {
            value: trimmed.to_owned(),
            reason: err.to_string(),
        });
    }
    TIMESTAMP_PARSER
        .parse_timestamp(trimmed)
        .map_err(|err| ParseError::InvalidTimestamp {
            value: trimmed.to_owned(),
            reason: err.to_string(),
        })
}

fn extract_endpoint(data: Option<&Value>, ip_key: &str, port_key: &str) -> Option<NetworkEndpoint> {
    let data_obj = data?.as_object()?;
    let ip_str = data_obj.get(ip_key)?.as_str()?.trim();
    let ip = ip_str.parse::<IpAddr>().ok()?;

    let port = data_obj.get(port_key).and_then(|val| match val {
        Value::Number(num) => num.as_u64().and_then(|p| u16::try_from(p).ok()),
        Value::String(s) => s.trim().parse::<u16>().ok(),
        _ => None,
    });

    Some(NetworkEndpoint { ip, port })
}

fn extract_initial_container_context(data: Option<&Value>) -> ContainerContext {
    let Some(data_obj) = data.and_then(Value::as_object) else {
        return ContainerContext::default();
    };

    let k8s_obj = data_obj.get("kubernetes").and_then(Value::as_object);
    let pod_name = k8s_obj
        .and_then(|k| k.get("pod_name").or_else(|| k.get("pod")))
        .and_then(Value::as_str)
        .and_then(|raw| PodName::new(raw).ok());

    let namespace = k8s_obj
        .and_then(|k| k.get("namespace_name").or_else(|| k.get("namespace")))
        .and_then(Value::as_str)
        .and_then(|raw| NamespaceName::new(raw).ok());

    let container_obj = data_obj
        .get("container")
        .or_else(|| data_obj.get("docker"))
        .and_then(Value::as_object);

    let container_id = container_obj
        .and_then(|c| c.get("id"))
        .and_then(Value::as_str)
        .map(|s| s.trim().to_owned())
        .filter(|s| !s.is_empty());

    let container_name = container_obj
        .and_then(|c| c.get("name"))
        .and_then(Value::as_str)
        .map(|s| s.trim().to_owned())
        .filter(|s| !s.is_empty());

    ContainerContext {
        pod_name,
        namespace,
        container_id,
        container_name,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::{error::Error, net::Ipv4Addr};

    #[test]
    fn parses_standard_wazuh_ssh_bruteforce_alert() -> Result<(), Box<dyn Error>> {
        let payload = br#"{
            "timestamp": "2026-12-10T22:15:30.123+0000",
            "rule": {
                "level": 10,
                "description": "sshd: brute force trying to get access to the system.",
                "id": "5712",
                "mitre": { "id": ["T1110"], "tactic": ["Credential Access"] },
                "groups": ["syslog", "sshd", "authentication_failures"]
            },
            "agent": { "id": "004", "name": "web-api-6d8f9c-abcde", "ip": "10.244.1.18" },
            "id": "1765404930.184920",
            "data": { "srcip": "198.51.100.42", "srcport": "54122", "dstuser": "root" }
        }"#;

        let alert = parse_wazuh_alert(payload)?;
        assert_eq!(alert.source_alert_id, "1765404930.184920");
        assert_eq!(alert.rule_id.as_str(), "5712");
        assert_eq!(alert.severity, Severity::Medium);
        assert_eq!(alert.mitre_ids, vec!["T1110"]);
        assert_eq!(
            alert.agent_ip,
            Some(IpAddr::V4(Ipv4Addr::new(10, 244, 1, 18)))
        );
        assert_eq!(
            alert.src,
            Some(NetworkEndpoint {
                ip: IpAddr::V4(Ipv4Addr::new(198, 51, 100, 42)),
                port: Some(54122),
            })
        );
        Ok(())
    }

    #[test]
    fn parses_kubernetes_enriched_reverse_shell_alert() -> Result<(), Box<dyn Error>> {
        let payload = br#"{
            "timestamp": "2026-12-10T23:01:05Z",
            "rule": {
                "level": 14,
                "description": "Reverse shell spawned inside container",
                "id": 100042,
                "mitre": { "id": "T1059.004" },
                "groups": ["attack", "containers"]
            },
            "agent": { "id": 12, "name": "worker-node-02" },
            "data": {
                "dstip": "203.0.113.99",
                "dstport": 4444,
                "kubernetes": { "pod_name": "payments-api-7f9b8c-x9k2p", "namespace_name": "prod" },
                "container": { "id": "containerd://9f8e7d6c5b4a3f2e1d0c", "name": "payments" }
            }
        }"#;

        let alert = parse_wazuh_alert(payload)?;
        assert_eq!(alert.rule_id.as_str(), "100042");
        assert_eq!(alert.severity, Severity::Critical);
        assert_eq!(alert.mitre_ids, vec!["T1059.004"]);
        assert_eq!(
            alert.container.pod_name.as_ref().map(PodName::as_str),
            Some("payments-api-7f9b8c-x9k2p")
        );
        assert_eq!(
            alert
                .container
                .namespace
                .as_ref()
                .map(NamespaceName::as_str),
            Some("prod")
        );
        assert_eq!(
            alert.dst,
            Some(NetworkEndpoint {
                ip: IpAddr::V4(Ipv4Addr::new(203, 0, 113, 99)),
                port: Some(4444),
            })
        );
        Ok(())
    }

    #[test]
    fn rejects_malformed_or_incomplete_wazuh_payloads() {
        assert!(matches!(
            parse_wazuh_alert(b"{not-json"),
            Err(ParseError::InvalidJson(_))
        ));

        assert_eq!(
            parse_wazuh_alert(br#"{"agent":{"id":"001","name":"node-1"}}"#),
            Err(ParseError::MissingField("rule"))
        );

        assert_eq!(
            parse_wazuh_alert(br#"{"rule":{"id":"5712","level":10},"agent":{"id":"001"}}"#),
            Err(ParseError::MissingField("agent.name"))
        );

        assert!(matches!(
            parse_wazuh_alert(
                br#"{"timestamp":"invalid-date","rule":{"id":"5712","level":10},"agent":{"id":"001","name":"pod-a"}}"#
            ),
            Err(ParseError::InvalidTimestamp { .. })
        ));
    }
}

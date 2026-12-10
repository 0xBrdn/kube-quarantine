// SPDX-License-Identifier: Apache-2.0

use crate::domain::ids::{AgentId, NamespaceName, PodName, RuleId};
use jiff::Timestamp;
use serde::{Deserialize, Serialize};
use std::{fmt, net::IpAddr};

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Severity {
    Low,
    Medium,
    High,
    Critical,
}

impl Severity {
    /// Maps Wazuh rule levels (`0..=16`) onto normalized incident severity tiers.
    #[must_use]
    pub const fn from_wazuh_level(level: u8) -> Self {
        match level {
            0..=6 => Self::Low,
            7..=10 => Self::Medium,
            11..=13 => Self::High,
            14..=u8::MAX => Self::Critical,
        }
    }

    #[must_use]
    pub const fn as_str(&self) -> &'static str {
        match self {
            Self::Low => "low",
            Self::Medium => "medium",
            Self::High => "high",
            Self::Critical => "critical",
        }
    }
}

impl fmt::Display for Severity {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct NetworkEndpoint {
    pub ip: IpAddr,
    pub port: Option<u16>,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ContainerContext {
    pub pod_name: Option<PodName>,
    pub namespace: Option<NamespaceName>,
    pub container_id: Option<String>,
    pub container_name: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SecurityAlert {
    pub source_alert_id: String,
    pub observed_at: Timestamp,
    pub rule_id: RuleId,
    pub rule_level: u8,
    pub rule_description: String,
    pub rule_groups: Vec<String>,
    pub mitre_ids: Vec<String>,
    pub severity: Severity,
    pub agent_id: AgentId,
    pub agent_name: String,
    pub agent_ip: Option<IpAddr>,
    pub src: Option<NetworkEndpoint>,
    pub dst: Option<NetworkEndpoint>,
    pub container: ContainerContext,
    pub raw_payload: serde_json::Value,
}

impl SecurityAlert {
    /// Computes a deterministic deduplication key scoped to target workload, rule, and time bucket.
    #[must_use]
    pub fn dedup_key(&self, window_secs: i64) -> String {
        let target = self
            .container
            .pod_name
            .as_ref()
            .map(PodName::as_str)
            .or(self.container.container_id.as_deref())
            .map_or_else(
                || {
                    self.agent_ip
                        .map_or_else(|| self.agent_name.clone(), |ip| ip.to_string())
                },
                ToOwned::to_owned,
            );

        let namespace = self
            .container
            .namespace
            .as_ref()
            .map_or("_unresolved", NamespaceName::as_str);

        let window = if window_secs > 0 {
            self.observed_at.as_second().div_euclid(window_secs)
        } else {
            0
        };

        format!("{namespace}:{target}:{}:{window}", self.rule_id)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::{error::Error, net::Ipv4Addr};

    fn sample_alert(timestamp_secs: i64) -> Result<SecurityAlert, Box<dyn Error>> {
        let observed_at = Timestamp::from_second(timestamp_secs)?;
        let raw_payload: serde_json::Value = serde_json::from_str(r#"{"id":"1733870000.12345"}"#)?;

        Ok(SecurityAlert {
            source_alert_id: "1733870000.12345".to_owned(),
            observed_at,
            rule_id: RuleId::new("5712")?,
            rule_level: 10,
            rule_description: "SSHD brute force trying to get access to the system".to_owned(),
            rule_groups: vec!["syslog".to_owned(), "sshd".to_owned()],
            mitre_ids: vec!["T1110".to_owned()],
            severity: Severity::from_wazuh_level(10),
            agent_id: AgentId::new("004")?,
            agent_name: "web-api-6d8f9c-abcde".to_owned(),
            agent_ip: Some(IpAddr::V4(Ipv4Addr::new(10, 244, 1, 18))),
            src: Some(NetworkEndpoint {
                ip: IpAddr::V4(Ipv4Addr::new(198, 51, 100, 42)),
                port: Some(54122),
            }),
            dst: None,
            container: ContainerContext {
                pod_name: Some(PodName::new("web-api-6d8f9c-abcde")?),
                namespace: Some(NamespaceName::new("prod")?),
                container_id: None,
                container_name: Some("api".to_owned()),
            },
            raw_payload,
        })
    }

    #[test]
    fn maps_wazuh_rule_levels_to_severity() {
        assert_eq!(Severity::from_wazuh_level(3), Severity::Low);
        assert_eq!(Severity::from_wazuh_level(10), Severity::Medium);
        assert_eq!(Severity::from_wazuh_level(12), Severity::High);
        assert_eq!(Severity::from_wazuh_level(15), Severity::Critical);
    }

    #[test]
    fn produces_stable_dedup_key_within_same_time_bucket() -> Result<(), Box<dyn Error>> {
        let first = sample_alert(1_700_000_110)?;
        let second = sample_alert(1_700_000_390)?;
        let next_window = sample_alert(1_700_000_410)?;

        assert_eq!(first.dedup_key(300), second.dedup_key(300));
        assert_ne!(first.dedup_key(300), next_window.dedup_key(300));
        assert_eq!(
            first.dedup_key(300),
            "prod:web-api-6d8f9c-abcde:5712:5666667"
        );
        Ok(())
    }
}

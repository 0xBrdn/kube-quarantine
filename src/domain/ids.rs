// SPDX-License-Identifier: Apache-2.0

use crate::error::DomainError;
use serde::{Deserialize, Serialize};
use std::fmt;
use uuid::Uuid;

const DNS_LABEL_MAX_LEN: usize = 63;

/// Time-ordered unique identifier backed by `UUIDv7`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(transparent)]
pub struct IncidentId(Uuid);

impl IncidentId {
    #[must_use]
    pub fn new() -> Self {
        Self(Uuid::now_v7())
    }

    #[must_use]
    pub const fn from_uuid(uuid: Uuid) -> Self {
        Self(uuid)
    }

    #[must_use]
    pub const fn as_uuid(&self) -> &Uuid {
        &self.0
    }
}

impl Default for IncidentId {
    fn default() -> Self {
        Self::new()
    }
}

impl fmt::Display for IncidentId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}", self.0)
    }
}

/// RFC 1123 compliant Kubernetes Pod name.
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(try_from = "String", into = "String")]
pub struct PodName(String);

impl PodName {
    /// Validates and constructs an RFC 1123 compliant Pod name.
    ///
    /// # Errors
    /// Returns [`DomainError::InvalidIdentifier`] if the value is empty, exceeds 63 characters,
    /// or contains characters outside `[a-z0-9-]`.
    pub fn new(value: impl Into<String>) -> Result<Self, DomainError> {
        let raw = value.into();
        validate_rfc1123_label(&raw)?;
        Ok(Self(raw))
    }

    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl TryFrom<String> for PodName {
    type Error = DomainError;

    fn try_from(value: String) -> Result<Self, Self::Error> {
        Self::new(value)
    }
}

impl From<PodName> for String {
    fn from(value: PodName) -> Self {
        value.0
    }
}

impl fmt::Display for PodName {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

/// RFC 1123 compliant Kubernetes Namespace name.
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(try_from = "String", into = "String")]
pub struct NamespaceName(String);

impl NamespaceName {
    /// Validates and constructs an RFC 1123 compliant Namespace name.
    ///
    /// # Errors
    /// Returns [`DomainError::InvalidIdentifier`] if the value is empty, exceeds 63 characters,
    /// or contains characters outside `[a-z0-9-]`.
    pub fn new(value: impl Into<String>) -> Result<Self, DomainError> {
        let raw = value.into();
        validate_rfc1123_label(&raw)?;
        Ok(Self(raw))
    }

    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl TryFrom<String> for NamespaceName {
    type Error = DomainError;

    fn try_from(value: String) -> Result<Self, Self::Error> {
        Self::new(value)
    }
}

impl From<NamespaceName> for String {
    fn from(value: NamespaceName) -> Self {
        value.0
    }
}

impl fmt::Display for NamespaceName {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

/// Wazuh rule identifier (non-empty ASCII alphanumeric/punctuation token).
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(try_from = "String", into = "String")]
pub struct RuleId(String);

impl RuleId {
    /// Validates and constructs a Wazuh rule identifier.
    ///
    /// # Errors
    /// Returns [`DomainError::InvalidIdentifier`] if the value is empty, exceeds 64 characters,
    /// or contains whitespace or non-ASCII bytes.
    pub fn new(value: impl Into<String>) -> Result<Self, DomainError> {
        let raw = value.into();
        if raw.is_empty() || raw.len() > 64 {
            return Err(DomainError::InvalidIdentifier {
                value: raw,
                reason: "rule id must be between 1 and 64 characters",
            });
        }
        if !raw.bytes().all(|b| b.is_ascii_graphic()) {
            return Err(DomainError::InvalidIdentifier {
                value: raw,
                reason: "rule id must contain only printable non-whitespace ASCII characters",
            });
        }
        Ok(Self(raw))
    }

    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl TryFrom<String> for RuleId {
    type Error = DomainError;

    fn try_from(value: String) -> Result<Self, Self::Error> {
        Self::new(value)
    }
}

impl From<RuleId> for String {
    fn from(value: RuleId) -> Self {
        value.0
    }
}

impl fmt::Display for RuleId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

/// Wazuh agent identifier.
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(try_from = "String", into = "String")]
pub struct AgentId(String);

impl AgentId {
    /// Validates and constructs a Wazuh agent identifier.
    ///
    /// # Errors
    /// Returns [`DomainError::InvalidIdentifier`] if the value is empty, exceeds 64 characters,
    /// or contains characters outside `[a-zA-Z0-9._-]`.
    pub fn new(value: impl Into<String>) -> Result<Self, DomainError> {
        let raw = value.into();
        if raw.is_empty() || raw.len() > 64 {
            return Err(DomainError::InvalidIdentifier {
                value: raw,
                reason: "agent id must be between 1 and 64 characters",
            });
        }
        if !raw
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_' || b == b'.')
        {
            return Err(DomainError::InvalidIdentifier {
                value: raw,
                reason: "agent id must contain only [a-zA-Z0-9._-]",
            });
        }
        Ok(Self(raw))
    }

    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl TryFrom<String> for AgentId {
    type Error = DomainError;

    fn try_from(value: String) -> Result<Self, Self::Error> {
        Self::new(value)
    }
}

impl From<AgentId> for String {
    fn from(value: AgentId) -> Self {
        value.0
    }
}

impl fmt::Display for AgentId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

fn validate_rfc1123_label(value: &str) -> Result<(), DomainError> {
    if value.is_empty() || value.len() > DNS_LABEL_MAX_LEN {
        return Err(DomainError::InvalidIdentifier {
            value: value.to_owned(),
            reason: "must be between 1 and 63 characters",
        });
    }

    let bytes = value.as_bytes();
    let starts_valid = bytes.first().is_some_and(u8::is_ascii_lowercase)
        || bytes.first().is_some_and(u8::is_ascii_digit);
    let ends_valid = bytes.last().is_some_and(u8::is_ascii_lowercase)
        || bytes.last().is_some_and(u8::is_ascii_digit);

    if !starts_valid || !ends_valid {
        return Err(DomainError::InvalidIdentifier {
            value: value.to_owned(),
            reason: "must start and end with a lowercase alphanumeric character",
        });
    }

    if !bytes
        .iter()
        .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || *b == b'-')
    {
        return Err(DomainError::InvalidIdentifier {
            value: value.to_owned(),
            reason: "must contain only lowercase alphanumeric characters or '-'",
        });
    }

    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn validates_rfc1123_pod_and_namespace_names() {
        assert!(PodName::new("web-frontend-7d9f8c6b5-xk2lp").is_ok());
        assert!(NamespaceName::new("prod-payments").is_ok());
        assert!(PodName::new("a").is_ok());

        assert!(PodName::new("").is_err());
        assert!(PodName::new("UpperCasePod").is_err());
        assert!(PodName::new("-leading-dash").is_err());
        assert!(PodName::new("trailing-dash-").is_err());
        assert!(PodName::new("invalid_underscore").is_err());
        assert!(PodName::new("a".repeat(64)).is_err());
    }

    #[test]
    fn validates_rule_and_agent_ids() {
        assert!(RuleId::new("5712").is_ok());
        assert!(RuleId::new("100201").is_ok());
        assert!(RuleId::new("").is_err());
        assert!(RuleId::new("rule with space").is_err());

        assert!(AgentId::new("001").is_ok());
        assert!(AgentId::new("worker-node_01.internal").is_ok());
        assert!(AgentId::new("bad/agent").is_err());
    }

    #[test]
    fn incident_ids_are_unique() {
        let first = IncidentId::new();
        let second = IncidentId::new();
        assert_ne!(first, second);
    }
}

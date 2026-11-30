//! ADR 0071 CaseOpenPin and migration models.

use std::collections::BTreeMap;

use integrity_cbor::{Value, canonicalize_cbor_value, sha256_bytes};
use serde::{Deserialize, Serialize};

/// Signed manifest extension binding case version history and offline libraries.
pub const CASE_PINS_EXPORT_EXTENSION: &str = "trellis.export.case-pins.v1";

/// Case version history and the historical libraries selected for export.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CasePinExport {
    pub open_pin: CaseOpenPin,
    pub migrations: Vec<([u8; 32], CaseOpenPin)>,
    pub semantics: BTreeMap<String, Vec<u8>>,
}

impl CasePinExport {
    /// Builds the signed manifest extension from the exact member bytes.
    ///
    /// # Errors
    /// Returns an error if a pin or member cannot be encoded.
    pub fn manifest_extension(&self) -> Result<Value, String> {
        let encode_pin = |pin: &CaseOpenPin| Value::serialized(pin).map_err(|err| err.to_string());
        let migrations = self
            .migrations
            .iter()
            .map(|(hash, pin)| {
                Ok(Value::Array(vec![
                    Value::Bytes(hash.to_vec()),
                    encode_pin(pin)?,
                ]))
            })
            .collect::<Result<Vec<_>, String>>()?;
        let semantics = self
            .semantics
            .iter()
            .map(|(path, bytes)| {
                (
                    Value::Text(path.clone()),
                    Value::Bytes(sha256_bytes(bytes).to_vec()),
                )
            })
            .collect();
        canonicalize_cbor_value(&Value::Map(vec![
            (Value::Text("open_pin".into()), encode_pin(&self.open_pin)?),
            (Value::Text("migrations".into()), Value::Array(migrations)),
            (Value::Text("semantics".into()), Value::Map(semantics)),
        ]))
        .map_err(|error| error.to_string())
    }
}

/// Checks the archive path shape for a historical replay library.
#[must_use]
pub fn is_case_semantics_path(path: &str) -> bool {
    let Some((spec, version)) = path
        .strip_prefix("semantics/")
        .and_then(|path| path.strip_suffix("/replay.md"))
        .and_then(|path| path.split_once('@'))
    else {
        return false;
    };
    matches!(spec, "formspec" | "wos" | "trellis")
        && !version.is_empty()
        && version
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || b"._-%".contains(&byte))
}

/// Four-dimensional version set pinned at case-open (ADR 0071 D-1).
#[derive(Clone, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct CaseOpenPin {
    pub formspec: FormspecPin,
    pub wos: WosPin,
    pub trellis: TrellisPin,
}

impl CaseOpenPin {
    pub fn new(
        definition_version: impl Into<String>,
        wos_workflow_version: impl Into<String>,
        envelope_version: impl Into<String>,
        conformance_class: impl Into<String>,
    ) -> Self {
        Self {
            formspec: FormspecPin {
                definition_version: definition_version.into(),
            },
            wos: WosPin {
                wos_workflow_version: wos_workflow_version.into(),
            },
            trellis: TrellisPin {
                envelope_version: envelope_version.into(),
                conformance_class: conformance_class.into(),
            },
        }
    }

    /// Validates that all required dimensions are non-empty and well-formed.
    pub fn validate(&self) -> Result<(), &'static str> {
        if self.formspec.definition_version.trim().is_empty() {
            return Err("formspec.definitionVersion is required and non-empty");
        }
        if self.wos.wos_workflow_version.trim().is_empty() {
            return Err("wos.$wosWorkflowVersion is required and non-empty");
        }
        self.trellis.envelope_phase()?;
        if self.trellis.conformance_class.trim().is_empty() {
            return Err("trellis.conformanceClass is required and non-empty");
        }
        Ok(())
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct FormspecPin {
    pub definition_version: String,
}

#[derive(Clone, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct WosPin {
    #[serde(rename = "$wosWorkflowVersion")]
    pub wos_workflow_version: String,
}

#[derive(Clone, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct TrellisPin {
    pub envelope_version: String,
    pub conformance_class: String,
}

impl TrellisPin {
    /// Returns the ordinal of a recognized phase in the Trellis lineage.
    pub fn envelope_phase(&self) -> Result<u8, &'static str> {
        match self.envelope_version.as_str() {
            "phase-1" => Ok(1),
            "phase-2" => Ok(2),
            "phase-3" => Ok(3),
            "phase-4" => Ok(4),
            _ => Err("trellis.envelopeVersion is outside the supported phase lineage"),
        }
    }
}

/// WOS provenance data for an ADR 0071 migration. The WOS schema uses dotted
/// field names for each pin set and a structured authority basis.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct MigrationPinChangedPayload {
    pub prior_pin_set: MigrationPinSet,
    pub new_pin_set: MigrationPinSet,
    pub authority_basis: MigrationAuthorityBasis,
    pub authorizing_actor_id: String,
    pub migration_rationale: String,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct MigrationPinSet {
    #[serde(rename = "formspec.definitionVersion")]
    pub definition_version: String,
    #[serde(rename = "wos.$wosWorkflowVersion")]
    pub wos_workflow_version: String,
    #[serde(rename = "trellis.envelopeVersion")]
    pub envelope_version: String,
    #[serde(rename = "trellis.conformanceClass")]
    pub conformance_class: String,
}

impl From<MigrationPinSet> for CaseOpenPin {
    fn from(pin: MigrationPinSet) -> Self {
        Self::new(
            pin.definition_version,
            pin.wos_workflow_version,
            pin.envelope_version,
            pin.conformance_class,
        )
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(
    tag = "kind",
    content = "value",
    rename_all = "camelCase",
    deny_unknown_fields
)]
pub enum MigrationAuthorityBasis {
    Uri(String),
    ActorPolicyRef(String),
}

impl MigrationAuthorityBasis {
    pub fn value(&self) -> &str {
        match self {
            Self::Uri(value) | Self::ActorPolicyRef(value) => value,
        }
    }
}

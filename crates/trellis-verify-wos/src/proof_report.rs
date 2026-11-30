//! Provider-neutral verification output for offline verifiers and certificate renderers.

use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};

pub(crate) const PROOF_CONTENT_UNREADABLE: &str = "proof_content_unreadable";
pub(crate) const ORIGINAL_SIGNATURE_PROOF_UNCHECKED: &str = "original_signature_proof_unchecked";
pub(crate) const CERTIFICATE_OPERATOR_TRUST_UNCHECKED: &str =
    "certificate_operator_trust_unchecked";
pub(crate) const CERTIFICATE_SIGNING_EVIDENCE_UNCHECKED: &str =
    "certificate_signing_evidence_unchecked";

/// High-level verdict for the verified case proof package.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum OverallVerdict {
    Valid,
    Invalid,
    Incomplete,
    AdvisoryFindings,
}

/// Severity classifications for verification findings.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum FindingSeverity {
    Advisory,
    Warning,
    Error,
    Fatal,
}

/// Information identifying the verifier engine and assurance tier.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct ReportProducerInfo {
    pub provider_id: String,
    pub provider_version: String,
    pub engine: String,
    pub assurance_tier: String,
}

/// Quantitative metrics summarizing verification outcome.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct ReportSummary {
    pub total_signing_acts: usize,
    pub valid_signing_acts: usize,
    pub total_receipts: usize,
    pub valid_receipts: usize,
    pub ledger_events_checked: usize,
    pub ledger_continuity_valid: bool,
    pub has_fatal_findings: bool,
}

/// Verification item for an individual signing act.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct SigningActVerificationItem {
    pub act_id: String,
    pub signer_identity: Option<String>,
    pub asserted_role: Option<String>,
    pub algorithm: Option<String>,
    pub key_id: Option<String>,
    pub signed_at: Option<DateTime<Utc>>,
    pub signature_valid: Option<bool>,
    pub digest_matches_payload: Option<bool>,
    pub payload_digest: Option<String>,
    pub intent: Option<String>,
}

/// Verification summary for the audit ledger stream.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct LedgerVerificationSummary {
    pub stream_id: String,
    pub events_checked: usize,
    pub merkle_root: String,
    pub root_anchored: bool,
    pub continuity_valid: bool,
}

/// Verification item for a custody or verification receipt.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct CustodyReceiptItem {
    pub receipt_id: String,
    pub signer_class: String,
    pub cose_valid: Option<bool>,
    pub issued_at: Option<DateTime<Utc>>,
}

/// Individual verification finding or advisory notice.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct VerificationFinding {
    pub code: String,
    pub severity: FindingSeverity,
    pub message: String,
    pub target_ref: Option<String>,
}

/// The provider-neutral verification report.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct ProofVerificationReport {
    pub report_id: String,
    pub case_id: Option<String>,
    pub generated_at: Option<DateTime<Utc>>,
    pub producer: ReportProducerInfo,
    pub overall_verdict: OverallVerdict,
    pub summary: ReportSummary,
    pub signing_acts: Vec<SigningActVerificationItem>,
    pub ledger_verification: Option<LedgerVerificationSummary>,
    pub custody_receipts: Vec<CustodyReceiptItem>,
    pub findings: Vec<VerificationFinding>,
}

impl ProofVerificationReport {
    /// Whether a renderer may present this report as passing.
    #[must_use]
    pub fn is_passing(&self) -> bool {
        matches!(
            self.overall_verdict,
            OverallVerdict::Valid | OverallVerdict::AdvisoryFindings
        ) && self.has_verified_ledger()
            && self
                .findings
                .iter()
                .all(|finding| finding.severity < FindingSeverity::Error)
            && self.summary.total_signing_acts == self.signing_acts.len()
            && self.summary.valid_signing_acts == self.signing_acts.len()
            && self.signing_acts.iter().all(|act| {
                act.signature_valid == Some(true) && act.digest_matches_payload == Some(true)
            })
            && self.summary.total_receipts == self.custody_receipts.len()
            && self.summary.valid_receipts == self.custody_receipts.len()
            && self
                .custody_receipts
                .iter()
                .all(|receipt| receipt.cose_valid == Some(true))
    }

    /// Whether a verified archive may be retained pending independent proof checks.
    ///
    /// A valid ledger and case metadata are required. Only missing protected-content
    /// access, independent signing evidence or external operator trust can defer proof.
    #[must_use]
    pub fn is_valid_for_archive_admission(&self) -> bool {
        if self.overall_verdict != OverallVerdict::Incomplete {
            return self.is_passing();
        }

        let deferred = |finding: &VerificationFinding| {
            finding.severity == FindingSeverity::Error
                && matches!(
                    finding.code.as_str(),
                    PROOF_CONTENT_UNREADABLE
                        | ORIGINAL_SIGNATURE_PROOF_UNCHECKED
                        | CERTIFICATE_OPERATOR_TRUST_UNCHECKED
                        | CERTIFICATE_SIGNING_EVIDENCE_UNCHECKED
                )
        };
        self.has_verified_ledger()
            && self.findings.iter().any(deferred)
            && self
                .findings
                .iter()
                .all(|finding| finding.severity < FindingSeverity::Error || deferred(finding))
            && self.summary.total_signing_acts == self.signing_acts.len()
            && self.summary.total_receipts == self.custody_receipts.len()
            && self.summary.valid_signing_acts
                == self
                    .signing_acts
                    .iter()
                    .filter(|act| {
                        act.signature_valid == Some(true)
                            && act.digest_matches_payload == Some(true)
                    })
                    .count()
            && self.summary.valid_receipts
                == self
                    .custody_receipts
                    .iter()
                    .filter(|receipt| receipt.cose_valid == Some(true))
                    .count()
            && self.signing_acts.iter().all(|act| {
                act.signature_valid != Some(false) && act.digest_matches_payload != Some(false)
            })
            && self
                .custody_receipts
                .iter()
                .all(|receipt| receipt.cose_valid != Some(false))
    }

    fn has_verified_ledger(&self) -> bool {
        self.case_id
            .as_ref()
            .is_some_and(|id| !id.trim().is_empty())
            && self.generated_at.is_some()
            && !self.summary.has_fatal_findings
            && self.summary.ledger_continuity_valid
            && self.ledger_verification.as_ref().is_some_and(|ledger| {
                ledger.continuity_valid
                    && ledger.root_anchored
                    && !ledger.stream_id.trim().is_empty()
                    && !ledger.merkle_root.trim().is_empty()
                    && ledger.events_checked > 0
                    && ledger.events_checked == self.summary.ledger_events_checked
            })
    }

    /// Whether the report contains a fatal finding.
    #[must_use]
    pub fn has_fatal_findings(&self) -> bool {
        self.findings
            .iter()
            .any(|finding| finding.severity == FindingSeverity::Fatal)
    }

    /// Returns the findings which invalidate the entire package.
    #[must_use]
    pub fn fatal_findings(&self) -> Vec<&VerificationFinding> {
        self.findings
            .iter()
            .filter(|finding| finding.severity == FindingSeverity::Fatal)
            .collect()
    }
}

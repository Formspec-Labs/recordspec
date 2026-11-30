//! Maps verified Trellis/WOS evidence to the provider-neutral report.

use chrono::{DateTime, Datelike, Utc};
use integrity_cbor::{
    decode_cbor_value, map_lookup_array, map_lookup_bytes, map_lookup_u64, sha256_bytes,
};
use integrity_cose::{decode_cose_sign1, decode_cose_sign1_array};
use integrity_verify::trellis::{
    CertificateAttestationAuthorityStatus, CertificateAuthorityRegistry, DomainExport, Severity,
    verify_export_zip_with_evidence,
};

use crate::OfflineSigningEvidence;
use crate::WosVerificationReport;
use crate::proof_report::{
    FindingSeverity, LedgerVerificationSummary, OverallVerdict, ProofVerificationReport,
    ReportProducerInfo, ReportSummary, VerificationFinding,
};
use crate::signing_evidence::{SigningChecks, check_signing_evidence};
use crate::validator::{TrustedWosRecordValidator, WosRecordValidator};

/// Verifies an export and returns its provider-neutral proof report. Optional
/// operator trust is selected outside the archive.
#[must_use]
pub fn verify_export_zip_proof_report(
    zip: &[u8],
    authorities: Option<&CertificateAuthorityRegistry>,
) -> ProofVerificationReport {
    verify_export_zip_proof_report_with_signing_evidence(zip, authorities, None)
}

/// Verifies an archive with independently selected operator trust and signing evidence.
#[must_use]
pub fn verify_export_zip_proof_report_with_signing_evidence(
    zip: &[u8],
    authorities: Option<&CertificateAuthorityRegistry>,
    signing_evidence: Option<&OfflineSigningEvidence>,
) -> ProofVerificationReport {
    verify_export_with_reports(zip, authorities, signing_evidence).1
}

pub(crate) fn verify_export_with_reports(
    zip: &[u8],
    authorities: Option<&CertificateAuthorityRegistry>,
    signing_evidence: Option<&OfflineSigningEvidence>,
) -> (WosVerificationReport, ProofVerificationReport) {
    let trusted = authorities.map(TrustedWosRecordValidator);
    let validator: &dyn integrity_verify::trellis::RecordValidator = match trusted.as_ref() {
        Some(validator) => validator,
        None => &WosRecordValidator,
    };
    let (verified, evidence) = verify_export_zip_with_evidence(zip, validator, |export| {
        (
            read_export_metadata(export),
            check_signing_evidence(export, signing_evidence),
        )
    });
    let report = WosVerificationReport::from(verified);
    let mut findings = Vec::new();
    let substrate = &report.trellis;
    for failures in [
        &substrate.event_failures,
        &substrate.checkpoint_failures,
        &substrate.proof_failures,
    ] {
        findings.extend(failures.iter().map(|failure| {
            finding(
                failure.kind.as_str(),
                FindingSeverity::Fatal,
                &failure.location,
                None,
            )
        }));
    }
    if !substrate.structure_verified || !substrate.integrity_verified {
        findings.push(finding(
            "substrate_integrity",
            FindingSeverity::Fatal,
            "Archive integrity verification failed",
            None,
        ));
    }
    findings.extend(
        substrate
            .warnings
            .iter()
            .map(|warning| finding("substrate_warning", FindingSeverity::Warning, warning, None)),
    );
    findings.extend(report.wos_findings.iter().map(|entry| {
        let severity = match entry.severity {
            Severity::Failure => FindingSeverity::Error,
            Severity::Advisory => FindingSeverity::Advisory,
        };
        finding(
            &entry.kind,
            severity,
            &entry.message,
            entry.event_hash.map(digest_ref),
        )
    }));
    for outcome in &substrate.certificates_of_completion {
        for code in &outcome.failures {
            findings.push(finding(
                code,
                FindingSeverity::Error,
                "Certificate verification check failed",
                Some(outcome.certificate_id.clone()),
            ));
        }
    }
    let (metadata, signing_checks) = evidence.unwrap_or_default();
    let SigningChecks {
        acts: signing_acts,
        receipts: custody_receipts,
        failures,
        mut incomplete,
        verified_certificates,
    } = signing_checks;
    findings.extend(failures);
    let invalid = !report.relying_party_valid()
        || findings
            .iter()
            .any(|entry| entry.severity >= FindingSeverity::Error);

    let (ledger, generated_at) = match metadata {
        Some((ledger, generated_at)) => (Some(ledger), generated_at),
        None => (None, None),
    };
    if substrate.integrity_verified && (ledger.is_none() || generated_at.is_none()) {
        incomplete.push(finding(
            "verified_export_metadata_unavailable",
            FindingSeverity::Error,
            "Verified ledger metadata or manifest time could not be read",
            None,
        ));
    }
    if !substrate.readability_verified && substrate.integrity_verified {
        incomplete.push(finding(
            crate::proof_report::PROOF_CONTENT_UNREADABLE,
            FindingSeverity::Error,
            "Protected proof content has not been independently checked",
            None,
        ));
    }
    for certificate in &substrate.certificates_of_completion {
        if certificate.attestation_authority == CertificateAttestationAuthorityStatus::Unchecked {
            incomplete.push(finding(
                crate::proof_report::CERTIFICATE_OPERATOR_TRUST_UNCHECKED,
                FindingSeverity::Error,
                "No external certificate operator trust was selected",
                Some(certificate.certificate_id.clone()),
            ));
        }
        if certificate.signer_count > 0 && !verified_certificates.contains(&certificate.event_index)
        {
            incomplete.push(finding(crate::proof_report::CERTIFICATE_SIGNING_EVIDENCE_UNCHECKED, FindingSeverity::Error, "Independent signature and applicable receipt checks are unavailable for certificate signing events", Some(certificate.certificate_id.clone())));
        }
    }
    let overall_verdict = if invalid {
        OverallVerdict::Invalid
    } else if !incomplete.is_empty() {
        OverallVerdict::Incomplete
    } else if findings.is_empty() {
        OverallVerdict::Valid
    } else {
        OverallVerdict::AdvisoryFindings
    };
    findings.extend(incomplete);
    let proof = ProofVerificationReport {
        report_id: digest_ref(sha256_bytes(zip)),
        case_id: ledger.as_ref().map(|summary| summary.stream_id.clone()),
        generated_at,
        producer: ReportProducerInfo {
            provider_id: "urn:trellis:verifier:offline".into(),
            provider_version: env!("CARGO_PKG_VERSION").into(),
            engine: "trellis-verify-wos".into(),
            assurance_tier: "cryptographic_merkle".into(),
        },
        overall_verdict,
        summary: ReportSummary {
            total_signing_acts: signing_acts.len(),
            valid_signing_acts: signing_acts
                .iter()
                .filter(|act| {
                    act.signature_valid == Some(true) && act.digest_matches_payload == Some(true)
                })
                .count(),
            total_receipts: custody_receipts.len(),
            valid_receipts: custody_receipts
                .iter()
                .filter(|receipt| receipt.cose_valid == Some(true))
                .count(),
            ledger_events_checked: ledger.as_ref().map_or(0, |summary| summary.events_checked),
            ledger_continuity_valid: ledger.is_some(),
            has_fatal_findings: findings
                .iter()
                .any(|entry| entry.severity == FindingSeverity::Fatal),
        },
        signing_acts,
        ledger_verification: ledger,
        custody_receipts,
        findings,
    };
    (report, proof)
}

fn read_export_metadata(
    export: &DomainExport<'_>,
) -> Option<(LedgerVerificationSummary, Option<DateTime<Utc>>)> {
    let manifest = decode_cose_sign1(export.members.get("000-manifest.cbor")?).ok()?;
    let manifest = decode_cbor_value(manifest.payload()?).ok()?;
    let manifest = manifest.as_map()?;
    let generated_at = match map_lookup_array(manifest, "generated_at").ok()? {
        [seconds, nanos] => DateTime::from_timestamp(
            seconds.as_integer()?.try_into().ok()?,
            nanos.as_integer()?.try_into().ok()?,
        ),
        _ => None,
    }
    .filter(|time| (0..=9999).contains(&time.year()));
    let scope = map_lookup_bytes(manifest, "scope").ok()?;
    let checkpoints = decode_cose_sign1_array(export.members.get("040-checkpoints.cbor")?).ok()?;
    let checkpoint = decode_cbor_value(checkpoints.last()?.payload()?).ok()?;
    let root = map_lookup_bytes(checkpoint.as_map()?, "tree_head_hash").ok()?;
    let events_checked = map_lookup_u64(manifest, "tree_size")
        .ok()?
        .try_into()
        .ok()?;
    Some((
        LedgerVerificationSummary {
            stream_id: format!("hex:{}", hex::encode(scope)),
            events_checked,
            merkle_root: format!("sha256:{}", hex::encode(root)),
            root_anchored: true,
            continuity_valid: true,
        },
        generated_at,
    ))
}

pub(crate) fn digest_ref(hash: [u8; 32]) -> String {
    format!("sha256:{}", hex::encode(hash))
}

pub(crate) fn nonempty(value: Option<String>) -> Option<String> {
    value.filter(|text| !text.is_empty())
}

pub(crate) fn finding(
    code: &str,
    severity: FindingSeverity,
    message: &str,
    target_ref: Option<String>,
) -> VerificationFinding {
    VerificationFinding {
        code: code.into(),
        severity,
        message: message.into(),
        target_ref,
    }
}

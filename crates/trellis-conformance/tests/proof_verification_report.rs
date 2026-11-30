use trellis_verify_wos::proof_report::{FindingSeverity, OverallVerdict, VerificationFinding};
use trellis_verify_wos::{ProofVerificationReport, verify_export_zip_proof_report};

const CLEAN_EXPORT: &[u8] = include_bytes!(
    "../../../fixtures/vectors/verify/001-export-001-two-event-chain/input-export.zip"
);
const SIGNED_EXPORT: &[u8] = include_bytes!(
    "../../../fixtures/vectors/export/015-certificate-v2-distinct-responses/expected-export.zip"
);
const MALFORMED_EXPORT: &[u8] = b"not a ZIP";

fn assert_wire_shape(report: &ProofVerificationReport) {
    let schema: serde_json::Value = serde_json::from_str(include_str!(
        "../../../specs/proof-verification-report.schema.json"
    ))
    .unwrap();
    let validator = jsonschema::options()
        .should_validate_formats(true)
        .build(&schema)
        .unwrap();
    let json = serde_json::to_value(report).unwrap();
    validator.validate(&json).unwrap();
    assert_eq!(
        serde_json::from_value::<ProofVerificationReport>(json).unwrap(),
        *report
    );
}

#[test]
fn trellis_produces_deterministic_verified_ledger_evidence() {
    let report = verify_export_zip_proof_report(CLEAN_EXPORT, None);
    assert_eq!(report.overall_verdict, OverallVerdict::Valid, "{report:?}");
    assert!(report.is_passing());
    let ledger = report.ledger_verification.as_ref().unwrap();
    assert_eq!(ledger.events_checked, 2);
    assert!(ledger.root_anchored && ledger.continuity_valid);
    assert_eq!(report, verify_export_zip_proof_report(CLEAN_EXPORT, None));
    assert_wire_shape(&report);
}

#[test]
fn trellis_reports_unchecked_original_signatures_and_receipts() {
    let report = verify_export_zip_proof_report(SIGNED_EXPORT, None);
    assert_eq!(
        report.overall_verdict,
        OverallVerdict::Incomplete,
        "{report:?}"
    );
    assert!(!report.is_passing());
    assert_eq!(report.summary.total_signing_acts, 2);
    assert_eq!(report.summary.valid_signing_acts, 0);
    assert!(
        report
            .signing_acts
            .iter()
            .all(|act| act.signature_valid.is_none())
    );
    assert!(
        report
            .findings
            .iter()
            .any(|finding| finding.code == "certificate_signing_evidence_unchecked")
    );
    assert_wire_shape(&report);
}

#[test]
fn malformed_export_emits_an_invalid_report_without_trusted_metadata() {
    let report = verify_export_zip_proof_report(MALFORMED_EXPORT, None);
    assert_eq!(report.overall_verdict, OverallVerdict::Invalid);
    assert!(!report.is_passing());
    assert!(report.summary.has_fatal_findings);
    assert!(report.case_id.is_none() && report.ledger_verification.is_none());
    assert_wire_shape(&report);
}

#[test]
fn independent_producer_and_renderer_use_the_same_shape() {
    let json = serde_json::json!({
        "reportId": "urn:example:report:001",
        "caseId": "case_001",
        "generatedAt": "2026-10-23T05:45:00Z",
        "producer": {
            "providerId": "urn:example:verifier",
            "providerVersion": "1.0.0",
            "engine": "independent-engine",
            "assuranceTier": "signed-checkpoint"
        },
        "overallVerdict": "advisory_findings",
        "summary": {
            "totalSigningActs": 0, "validSigningActs": 0, "totalReceipts": 0, "validReceipts": 0,
            "ledgerEventsChecked": 2, "ledgerContinuityValid": true, "hasFatalFindings": false
        },
        "signingActs": [],
        "ledgerVerification": {
            "streamId": "case_001", "eventsChecked": 2, "merkleRoot": "sha256:example",
            "rootAnchored": true, "continuityValid": true
        },
        "custodyReceipts": [],
        "findings": [{
            "code": "example_advisory", "severity": "advisory",
            "message": "Original retained layout used", "targetRef": null
        }]
    });
    let mut report: ProofVerificationReport = serde_json::from_value(json.clone()).unwrap();
    assert_wire_shape(&report);
    assert_eq!(serde_json::to_value(&report).unwrap(), json);
    assert!(report.is_passing());
    let mut missing_metadata = report.clone();
    missing_metadata.generated_at = None;
    assert!(!missing_metadata.is_passing());
    report.findings.push(VerificationFinding {
        code: "receipt_invalid".into(),
        severity: FindingSeverity::Error,
        message: "Receipt signature failed".into(),
        target_ref: None,
    });
    assert!(!report.is_passing());
}

#[test]
fn archive_admission_requires_verified_metadata_and_limits_deferred_checks() {
    let clean = verify_export_zip_proof_report(CLEAN_EXPORT, None);
    assert!(clean.is_valid_for_archive_admission());
    let signed = verify_export_zip_proof_report(SIGNED_EXPORT, None);
    assert!(signed.is_valid_for_archive_admission(), "{signed:?}");
    assert!(
        !verify_export_zip_proof_report(MALFORMED_EXPORT, None).is_valid_for_archive_admission()
    );

    let mut deferred = clean.clone();
    deferred.overall_verdict = OverallVerdict::Incomplete;
    assert!(!deferred.is_valid_for_archive_admission());
    deferred.findings.push(VerificationFinding {
        code: "proof_content_unreadable".into(),
        severity: FindingSeverity::Error,
        message: "Protected proof content needs a reader".into(),
        target_ref: None,
    });
    assert!(deferred.is_valid_for_archive_admission());
    assert!(!deferred.is_passing());

    let mut cases = [
        deferred.clone(),
        deferred.clone(),
        deferred.clone(),
        deferred.clone(),
        deferred.clone(),
        deferred.clone(),
        signed.clone(),
        signed,
    ];
    cases[0].case_id = None;
    cases[1].generated_at = None;
    cases[2].ledger_verification = None;
    cases[3]
        .ledger_verification
        .as_mut()
        .unwrap()
        .continuity_valid = false;
    cases[4].findings.push(VerificationFinding {
        code: "verified_export_metadata_unavailable".into(),
        severity: FindingSeverity::Error,
        message: "Missing verified metadata".into(),
        target_ref: None,
    });
    cases[5].findings[0].severity = FindingSeverity::Fatal;
    cases[6].signing_acts[0].signature_valid = Some(false);
    cases[7].findings.push(VerificationFinding {
        code: "unrecognized_verification_error".into(),
        severity: FindingSeverity::Error,
        message: "Unrecognized error".into(),
        target_ref: None,
    });
    for report in cases {
        assert!(!report.is_valid_for_archive_admission(), "{report:?}");
    }
}

const CONTROLLED_EXPORT: &[u8] =
    include_bytes!("../../../fixtures/proof-report/signed-certificate.zip");
const CONTROLLED_AUTHORITIES: &[u8] =
    include_bytes!("../../../fixtures/proof-report/certificate-authorities.json");
const CONTROLLED_SIGNING_EVIDENCE: &[u8] =
    include_bytes!("../../../fixtures/proof-report/signing-evidence.json");

fn controlled_proof(
    evidence: &trellis_verify_wos::OfflineSigningEvidence,
) -> ProofVerificationReport {
    let registry =
        trellis_verify_wos::certificate_authorities_from_json(CONTROLLED_AUTHORITIES).unwrap();
    let report = trellis_verify_wos::verify_export_zip_proof_report_with_signing_evidence(
        CONTROLLED_EXPORT,
        Some(&registry),
        Some(evidence),
    );
    assert_wire_shape(&report);
    report
}

fn controlled_evidence() -> trellis_verify_wos::OfflineSigningEvidence {
    trellis_verify_wos::signing_evidence_from_json(CONTROLLED_SIGNING_EVIDENCE).unwrap()
}

#[test]
fn offline_proof_verifies_and_renders_genuine_signing_and_receipt_evidence() {
    let evidence = controlled_evidence();
    let report = controlled_proof(&evidence);
    assert_eq!(report.overall_verdict, OverallVerdict::Valid, "{report:?}");
    assert_eq!(report, controlled_proof(&evidence));
    assert_eq!(report.summary.total_signing_acts, 2);
    assert_eq!(report.summary.valid_signing_acts, 2);
    assert_eq!(report.summary.total_receipts, 2);
    assert_eq!(report.summary.valid_receipts, 2);
    assert!(report.is_passing());

    let html = trellis_verify_wos::render_proof_report_html(&report).unwrap();
    let ledger = report.ledger_verification.as_ref().unwrap();
    for value in [
        &report.producer.provider_id,
        &report.producer.provider_version,
        &report.producer.engine,
        &report.producer.assurance_tier,
        &ledger.merkle_root,
    ] {
        assert!(html.contains(value));
    }
    for item in &report.signing_acts {
        assert!(html.contains(item.algorithm.as_ref().unwrap()));
        assert!(html.contains(&item.signed_at.unwrap().to_rfc3339()));
    }
    let mut inconsistent = report.clone();
    inconsistent.summary.valid_receipts = 0;
    assert!(trellis_verify_wos::render_proof_report_html(&inconsistent).is_err());
    assert!(trellis_verify_wos::render_proof_failure_html(&report).is_err());

    let registry =
        trellis_verify_wos::certificate_authorities_from_json(CONTROLLED_AUTHORITIES).unwrap();
    let retained = trellis_verify_wos::certificate_html_from_export_with_evidence(
        CONTROLLED_EXPORT,
        "urn:test:certificate",
        Some(&registry),
        Some(&evidence),
    )
    .unwrap();
    assert_eq!(retained.proof_report, report);
    assert_eq!(
        retained.bytes,
        include_bytes!("../../../fixtures/proof-report/certificate.html")
    );
}

#[test]
fn missing_required_receipt_blocks_only_the_certificate_evidence() {
    let mut evidence = controlled_evidence();
    evidence.custody_receipts.pop().unwrap();
    let report = controlled_proof(&evidence);
    assert_eq!(report.overall_verdict, OverallVerdict::Incomplete);
    assert_eq!(report.summary.valid_signing_acts, 2);
    assert_eq!(report.summary.valid_receipts, 1);
    assert!(
        report
            .findings
            .iter()
            .any(|row| row.code == "certificate_signing_evidence_unchecked")
    );
    assert!(
        !report
            .findings
            .iter()
            .any(|row| row.code == "original_signature_proof_unchecked")
    );
    assert!(trellis_verify_wos::render_proof_report_html(&report).is_err());

    let mut report = report;
    report.findings[0]
        .message
        .push_str(" <script>alert(1)</script>");
    let html = trellis_verify_wos::render_proof_failure_html(&report).unwrap();
    assert!(html.contains("certificate_signing_evidence_unchecked"));
    assert!(html.contains("&lt;script&gt;alert(1)&lt;/script&gt;"));
    assert!(!html.contains("<script>"));
}

#[test]
fn signed_payload_tampering_does_not_hide_the_distinct_response_hash_check() {
    let mut evidence = controlled_evidence();
    evidence.signing_acts[0].signed_payload_bytes.push(b' ');
    let report = controlled_proof(&evidence);
    assert_eq!(report.overall_verdict, OverallVerdict::Invalid);
    assert_eq!(report.signing_acts[0].digest_matches_payload, Some(false));
    assert!(
        report
            .findings
            .iter()
            .any(|row| row.code == "signed_payload_digest_mismatch")
    );
    assert!(
        !report
            .findings
            .iter()
            .any(|row| row.code == "response_hash_mismatch")
    );
    assert_eq!(report.summary.valid_signing_acts, 1);
    assert!(!report.is_passing());
}

#[test]
fn offline_proof_refuses_key_substitution_and_receipt_replay() {
    let mut untrusted = controlled_evidence();
    untrusted.signing_keys[0].public_key[0] ^= 1;
    let report = controlled_proof(&untrusted);
    assert_eq!(report.overall_verdict, OverallVerdict::Invalid);
    assert_eq!(report.signing_acts[0].signature_valid, Some(false));
    assert_eq!(report.signing_acts[0].digest_matches_payload, Some(true));

    let mut untrusted = controlled_evidence();
    untrusted.receipt_keys[0].key_id[0] ^= 1;
    let report = controlled_proof(&untrusted);
    assert_eq!(report.overall_verdict, OverallVerdict::Invalid);
    assert_eq!(report.custody_receipts[0].cose_valid, Some(false));

    let mut swapped = controlled_evidence();
    let first_receipt = swapped.custody_receipts[0].cose_sign1.clone();
    swapped.custody_receipts[0].cose_sign1 = swapped.custody_receipts[1].cose_sign1.clone();
    swapped.custody_receipts[1].cose_sign1 = first_receipt;
    let report = controlled_proof(&swapped);
    assert_eq!(report.overall_verdict, OverallVerdict::Invalid);
    assert_eq!(report.summary.valid_receipts, 0);
    assert!(
        report
            .findings
            .iter()
            .any(|row| row.code == "custody_receipt_binding_mismatch")
    );
}

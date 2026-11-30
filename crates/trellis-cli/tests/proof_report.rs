use std::path::{Path, PathBuf};
use std::process::Command;

fn export(name: &str) -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../../fixtures/vectors/export")
        .join(name)
        .join("expected-export.zip")
}

#[test]
fn incomplete_proof_report_prints_the_verdict_and_exits_nonzero() {
    let output = Command::new(env!("CARGO_BIN_EXE_trellis-cli"))
        .arg("verify-export")
        .arg(export("015-certificate-v2-distinct-responses"))
        .arg("--proof-report")
        .output()
        .unwrap();
    assert_eq!(output.status.code(), Some(1));
    let report: serde_json::Value = serde_json::from_slice(&output.stdout).unwrap();
    assert_eq!(report["overallVerdict"], "incomplete");
}

#[test]
fn certificate_command_refuses_to_write_an_incomplete_proof() {
    let dir = tempfile::tempdir().unwrap();
    let destination = dir.path().join("incomplete-certificate.html");
    let output = Command::new(env!("CARGO_BIN_EXE_trellis-cli"))
        .arg("certificate")
        .arg(export("015-certificate-v2-distinct-responses"))
        .args(["--certificate-id", "urn:test:certificate", "--out"])
        .arg(&destination)
        .output()
        .unwrap();
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert_eq!(output.status.code(), Some(1), "{stderr}");
    assert!(
        stderr.contains("certificate proof verification verdict: Incomplete"),
        "{stderr}"
    );
    assert!(!destination.exists());
}

const CONTROLLED_EXPORT: &str = "../../../fixtures/proof-report/signed-certificate.zip";
const AUTHORITIES: &str = "../../../fixtures/proof-report/certificate-authorities.json";
const EVIDENCE: &[u8] = include_bytes!("../../../fixtures/proof-report/signing-evidence.json");

struct ProofRun {
    dir: tempfile::TempDir,
    evidence: PathBuf,
    authority: PathBuf,
    zip: PathBuf,
}

impl ProofRun {
    fn new() -> Self {
        let dir = tempfile::tempdir().unwrap();
        let evidence = dir.path().join("evidence.json");
        std::fs::write(&evidence, EVIDENCE).unwrap();
        let fixture_dir = Path::new(env!("CARGO_MANIFEST_DIR")).join("tests");
        Self {
            dir,
            evidence,
            authority: fixture_dir.join(AUTHORITIES),
            zip: fixture_dir.join(CONTROLLED_EXPORT),
        }
    }

    fn inputs(&self, command: &mut Command, authorities: bool, evidence: bool) {
        if authorities {
            command
                .arg("--certificate-authorities")
                .arg(&self.authority);
        }
        if evidence {
            command.arg("--signing-evidence").arg(&self.evidence);
        }
    }

    fn report(&self, authorities: bool, evidence: bool, expected_exit: i32) -> serde_json::Value {
        let mut command = Command::new(env!("CARGO_BIN_EXE_trellis-cli"));
        command
            .arg("verify-export")
            .arg(&self.zip)
            .arg("--proof-report");
        self.inputs(&mut command, authorities, evidence);
        let output = command.output().unwrap();
        assert_eq!(
            output.status.code(),
            Some(expected_exit),
            "{}",
            String::from_utf8_lossy(&output.stderr)
        );
        serde_json::from_slice(&output.stdout).unwrap()
    }

    fn certificate(&self, authorities: bool, evidence: bool, expected_exit: i32) {
        let destination = self.dir.path().join("certificate.html");
        let mut command = Command::new(env!("CARGO_BIN_EXE_trellis-cli"));
        command
            .arg("certificate")
            .arg(&self.zip)
            .args(["--certificate-id", "urn:test:certificate", "--out"])
            .arg(&destination);
        self.inputs(&mut command, authorities, evidence);
        let output = command.output().unwrap();
        assert_eq!(
            output.status.code(),
            Some(expected_exit),
            "{}",
            String::from_utf8_lossy(&output.stderr)
        );
        if expected_exit == 0 {
            assert_eq!(
                std::fs::read(destination).unwrap(),
                include_bytes!("../../../fixtures/proof-report/certificate.html")
            );
        } else {
            assert!(!destination.exists());
        }
    }

    fn alter_evidence(&self, pointer: &str, tamper: impl FnOnce(&mut Vec<u8>)) {
        use base64::{Engine as _, engine::general_purpose::STANDARD};

        let mut evidence: serde_json::Value = serde_json::from_slice(EVIDENCE).unwrap();
        let field = evidence.pointer_mut(pointer).unwrap();
        let mut bytes = STANDARD.decode(field.as_str().unwrap()).unwrap();
        tamper(&mut bytes);
        *field = serde_json::Value::String(STANDARD.encode(bytes));
        std::fs::write(&self.evidence, serde_json::to_vec(&evidence).unwrap()).unwrap();
    }
}

#[test]
fn controlled_signatures_and_receipts_pass_and_write_exact_html() {
    let run = ProofRun::new();
    let report = run.report(true, true, 0);
    assert_eq!(report["overallVerdict"], "valid", "{report:#}");
    let summary = &report["summary"];
    assert_eq!(summary["validSigningActs"], 2);
    assert_eq!(summary["validSigningActs"], summary["totalSigningActs"]);
    assert_eq!(summary["validReceipts"], 2);
    assert_eq!(summary["validReceipts"], summary["totalReceipts"]);
    let schema: serde_json::Value = serde_json::from_str(include_str!(
        "../../../specs/proof-verification-report.schema.json"
    ))
    .unwrap();
    jsonschema::options()
        .should_validate_formats(true)
        .build(&schema)
        .unwrap()
        .validate(&report)
        .unwrap();
    run.certificate(true, true, 0);
}

#[test]
fn controlled_certificate_requires_both_external_inputs() {
    let run = ProofRun::new();
    for (authorities, evidence, finding) in [
        (false, true, "certificate_operator_trust_unchecked"),
        (true, false, "certificate_signing_evidence_unchecked"),
    ] {
        let report = run.report(authorities, evidence, 1);
        assert_eq!(report["overallVerdict"], "incomplete", "{report:#}");
        assert!(
            report["findings"]
                .as_array()
                .unwrap()
                .iter()
                .any(|row| row["code"] == finding)
        );
        run.certificate(authorities, evidence, 1);
    }
}

#[test]
fn tampered_original_signature_is_invalid_and_writes_no_html() {
    let run = ProofRun::new();
    run.alter_evidence("/signingActs/0/coseSign1", |bytes| {
        *bytes.last_mut().unwrap() ^= 1
    });
    let report = run.report(true, true, 1);
    assert_eq!(report["overallVerdict"], "invalid", "{report:#}");
    assert_eq!(report["signingActs"][0]["signatureValid"], false);
    assert_eq!(report["signingActs"][0]["digestMatchesPayload"], true);
    run.certificate(true, true, 1);
}

#[test]
fn tampered_response_is_invalid_and_writes_no_html() {
    let run = ProofRun::new();
    run.alter_evidence("/signingActs/0/responseBytes", |bytes| bytes.push(b' '));
    let report = run.report(true, true, 1);
    assert_eq!(report["overallVerdict"], "invalid", "{report:#}");
    assert_eq!(report["signingActs"][0]["digestMatchesPayload"], false);
    assert_eq!(report["signingActs"][0]["signatureValid"], true);
    run.certificate(true, true, 1);
}

#[test]
fn tampered_custody_receipt_is_invalid_and_writes_no_html() {
    let run = ProofRun::new();
    run.alter_evidence("/custodyReceipts/0/coseSign1", |bytes| {
        *bytes.last_mut().unwrap() ^= 1
    });
    let report = run.report(true, true, 1);
    assert_eq!(report["overallVerdict"], "invalid", "{report:#}");
    assert_eq!(report["custodyReceipts"][0]["coseValid"], false);
    run.certificate(true, true, 1);
}

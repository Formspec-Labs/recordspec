// Rust guideline compliant 2026-02-21
//! Trellis smoke checks, manual completion and exact certificate extraction.

#![forbid(unsafe_code)]

use std::fs;
use std::path::Path;

use integrity_verify::trellis::{Severity, verify_single_event};
use trellis_cddl::parse_ed25519_cose_key;
use trellis_core::{AuthoredEvent, SigningKeyMaterial, append_event};
use trellis_store_memory::MemoryStore;

#[derive(Clone, Copy)]
struct FixtureCase {
    label: &'static str,
    vector_dir: &'static str,
    key_file: &'static str,
}

const FIXTURE_001: FixtureCase = FixtureCase {
    label: "001",
    vector_dir: "001-minimal-inline-payload",
    key_file: "issuer-001.cose_key",
};

const FIXTURE_002: FixtureCase = FixtureCase {
    label: "002",
    vector_dir: "002-rotation-signing-key",
    key_file: "issuer-002.cose_key",
};

fn main() {
    let args: Vec<String> = std::env::args().collect();
    if let Err(message) = run(args.as_slice()) {
        eprintln!("{message}");
        std::process::exit(1);
    }
}

fn usage_top_level() -> String {
    "usage: trellis-cli <certificate|append-001|append-002|verify-001|verify-002|verify-export <bundle.zip> [--proof-report] [--certificate-authorities <registry.json>] [--signing-evidence <evidence.json>]>\n\
     \n\
     Fixture commands mirror a small smoke subset of the Trellis append corpus.\n\
     `verify-export` verifies a Trellis/WOS export ZIP through trellis-verify-wos.\n\
     Run the full committed vector set via the `trellis-conformance` binary."
        .to_string()
}

fn run(args: &[String]) -> Result<(), String> {
    let command = args
        .get(1)
        .map(String::as_str)
        .ok_or_else(usage_top_level)?;
    dispatch_command(args, command)
}

fn dispatch_command(args: &[String], command: &str) -> Result<(), String> {
    match command {
        "append-001" => append_fixture_command(&FIXTURE_001),
        "append-002" => append_fixture_command(&FIXTURE_002),
        "verify-001" => verify_fixture_command(&FIXTURE_001),
        "verify-002" => verify_fixture_command(&FIXTURE_002),
        "verify-export" => verify_export_command(args),
        "certificate" => certificate_command(args),
        _ => Err(format!("unknown command `{command}`")),
    }
}

fn append_fixture_command(fixture: &FixtureCase) -> Result<(), String> {
    let (authored_event, signing_key) = fixture_inputs(fixture)?;
    let mut store = MemoryStore::new();
    let artifacts = append_event(
        &mut store,
        &SigningKeyMaterial::new(signing_key),
        &AuthoredEvent::new(authored_event),
    )
    .map_err(|error| error.to_string())?;

    println!(
        "append/{} canonical={} signed={} append_head={}",
        fixture.label,
        artifacts.canonical_event.len(),
        artifacts.signed_event.len(),
        artifacts.append_head.len()
    );
    Ok(())
}

fn verify_fixture_command(fixture: &FixtureCase) -> Result<(), String> {
    let key_bytes = fs::read(key_path(fixture.key_file))
        .map_err(|error| format!("failed to read key fixture: {error}"))?;
    let parsed_key = parse_ed25519_cose_key(&key_bytes).map_err(|error| error.to_string())?;
    let signed_event = fs::read(fixture_root(fixture.vector_dir).join("expected-event.cbor"))
        .map_err(|error| format!("failed to read event fixture: {error}"))?;

    let report = verify_single_event(parsed_key.public_key, &signed_event)
        .map_err(|error| error.to_string())?;
    println!(
        "structure_verified={} integrity_verified={} readability_verified={}",
        report.structure_verified, report.integrity_verified, report.readability_verified
    );
    Ok(())
}

fn verify_export_command(args: &[String]) -> Result<(), String> {
    let path = args
        .get(2)
        .ok_or_else(|| "usage: trellis-cli verify-export <bundle.zip>".to_string())?;
    let bytes = fs::read(path)
        .map_err(|error| format!("failed to read export bundle `{path}`: {error}"))?;
    let options = &args[3..];
    let proof = options.first().is_some_and(|flag| flag == "--proof-report");
    let options = if proof { &options[1..] } else { options };
    let (authorities, evidence) = load_proof_inputs(options, proof, VERIFY_EXPORT_USAGE)?;
    if proof {
        let report = trellis_verify_wos::verify_export_zip_proof_report_with_signing_evidence(
            &bytes,
            authorities.as_ref(),
            evidence.as_ref(),
        );
        let json = serde_json::to_string_pretty(&report).map_err(|error| error.to_string())?;
        println!("{json}");
        return if report.is_passing() {
            Ok(())
        } else {
            Err(format!(
                "proof verification verdict: {:?}",
                report.overall_verdict
            ))
        };
    }
    let report = match authorities.as_ref() {
        Some(registry) => {
            trellis_verify_wos::verify_export_zip_with_certificate_authorities(&bytes, registry)
        }
        None => trellis_verify_wos::verify_export_zip(&bytes),
    };
    for certificate in &report.trellis.certificates_of_completion {
        println!(
            "certificate={} operator_authority={:?} failures={:?}",
            certificate.certificate_id, certificate.attestation_authority, certificate.failures
        );
    }
    for warning in &report.trellis.warnings {
        println!("warning={warning:?}");
    }
    let trellis_failures = report.trellis.event_failures.len()
        + report.trellis.checkpoint_failures.len()
        + report.trellis.proof_failures.len();
    let wos_failures = report
        .wos_findings
        .iter()
        .filter(|finding| finding.severity == Severity::Failure)
        .count();
    let failures = trellis_failures + wos_failures;

    println!(
        "verified={} trellis_failures={} wos_findings={}",
        report.trellis.structure_verified && report.trellis.integrity_verified && failures == 0,
        trellis_failures,
        report.wos_findings.len()
    );
    if report.trellis.structure_verified && report.trellis.integrity_verified && failures == 0 {
        Ok(())
    } else {
        Err(format!(
            "export verification failed with {failures} failure finding(s)"
        ))
    }
}

fn certificate_command(args: &[String]) -> Result<(), String> {
    let [_, _, zip, id_flag, id, out_flag, destination, options @ ..] = args else {
        return Err(CERTIFICATE_USAGE.into());
    };
    if id_flag != "--certificate-id" || out_flag != "--out" {
        return Err(CERTIFICATE_USAGE.into());
    }
    let zip = read_bounded(zip, 16 * 1024 * 1024)?;
    let (registry, evidence) = load_proof_inputs(options, true, CERTIFICATE_USAGE)?;
    let certificate = trellis_verify_wos::certificate_html_from_export_with_evidence(
        &zip,
        id,
        registry.as_ref(),
        evidence.as_ref(),
    )?;
    if !certificate.proof_report.is_passing() {
        return Err(format!(
            "certificate proof verification verdict: {:?}",
            certificate.proof_report.overall_verdict
        ));
    }
    use std::io::Write;
    let mut output = fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(destination)
        .map_err(|_| "certificate output must be a new writable file")?;
    output
        .write_all(&certificate.bytes)
        .map_err(|_| "certificate output write failed")?;
    println!(
        "retained_html_bytes={} operator_authority={:?}",
        certificate.bytes.len(),
        certificate.operator_authority
    );
    Ok(())
}

const VERIFY_EXPORT_USAGE: &str = "usage: trellis-cli verify-export <bundle.zip> [--proof-report] [--certificate-authorities <registry.json>] [--signing-evidence <evidence.json>]";
const CERTIFICATE_USAGE: &str = "usage: trellis-cli certificate <bundle.zip> --certificate-id <id> --out <certificate.html> [--certificate-authorities <registry.json>] [--signing-evidence <evidence.json>]";

type ProofInputs = (
    Option<integrity_verify::trellis::CertificateAuthorityRegistry>,
    Option<trellis_verify_wos::OfflineSigningEvidence>,
);

fn load_proof_inputs(
    args: &[String],
    allow_signing_evidence: bool,
    usage: &str,
) -> Result<ProofInputs, String> {
    let mut options = args.chunks_exact(2);
    let mut registry_path = None;
    let mut evidence_path = None;
    for pair in &mut options {
        let path = match pair[0].as_str() {
            "--certificate-authorities" => &mut registry_path,
            "--signing-evidence" if allow_signing_evidence => &mut evidence_path,
            _ => return Err(usage.into()),
        };
        if path.replace(pair[1].as_str()).is_some() {
            return Err(usage.into());
        }
    }
    if !options.remainder().is_empty() {
        return Err(usage.into());
    }
    let registry = registry_path
        .map(|path| {
            trellis_verify_wos::certificate_authorities_from_json(&read_bounded(path, 32 * 1024)?)
        })
        .transpose()?;
    let evidence = evidence_path
        .map(|path| {
            trellis_verify_wos::signing_evidence_from_json(&read_bounded(
                path,
                trellis_verify_wos::MAX_SIGNING_EVIDENCE_BYTES,
            )?)
        })
        .transpose()?;
    Ok((registry, evidence))
}

fn read_bounded(path: &str, maximum: usize) -> Result<Vec<u8>, String> {
    use std::io::Read;
    let file = fs::File::open(path).map_err(|_| "requested input file is unavailable")?;
    let mut bytes = Vec::new();
    file.take(maximum as u64 + 1)
        .read_to_end(&mut bytes)
        .map_err(|_| "requested input file is unreadable")?;
    if bytes.len() > maximum {
        return Err("requested input file exceeds limit".into());
    }
    Ok(bytes)
}

fn fixture_inputs(fixture: &FixtureCase) -> Result<(Vec<u8>, Vec<u8>), String> {
    let authored_event =
        fs::read(fixture_root(fixture.vector_dir).join("input-author-event-hash-preimage.cbor"))
            .map_err(|error| format!("failed to read authored fixture: {error}"))?;
    let signing_key = fs::read(key_path(fixture.key_file))
        .map_err(|error| format!("failed to read key fixture: {error}"))?;
    Ok((authored_event, signing_key))
}

fn fixture_root(dir: &str) -> std::path::PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join(format!("../../fixtures/vectors/append/{dir}"))
}

fn key_path(file: &str) -> std::path::PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join(format!("../../fixtures/vectors/_keys/{file}"))
}

#[cfg(test)]
mod tests {
    use super::{dispatch_command, run};

    #[test]
    fn dispatch_rejects_unknown_command() {
        assert_eq!(
            dispatch_command(
                &["trellis-cli".into(), "not-a-real-command".into()],
                "not-a-real-command"
            )
            .unwrap_err(),
            "unknown command `not-a-real-command`"
        );
    }

    #[test]
    fn dispatch_accepts_fixture_command_names() {
        for cmd in ["append-001", "append-002", "verify-001", "verify-002"] {
            assert!(
                dispatch_command(&["trellis-cli".into(), cmd.into()], cmd).is_ok(),
                "fixture command `{cmd}` should run against committed vectors"
            );
        }
    }

    #[test]
    fn verify_export_requires_path() {
        let err = run(&["trellis-cli".into(), "verify-export".into()]).unwrap_err();
        assert!(err.contains("verify-export <bundle.zip>"), "{err}");
    }
}

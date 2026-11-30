//! Shared ADR 0071 vectors at the WOS validator boundary.

use integrity_verify::trellis::{DomainEvent, RecordValidator, Severity, TrellisTimestamp};
use trellis_verify_wos::WosRecordValidator;

#[test]
fn shared_case_pin_vectors() {
    let root = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../../fixtures/vectors/wos-case-pins");
    let cases = [
        ("pin-set", None),
        ("pin-mutation-rejected", Some(("pin_mutation_rejected", 1))),
        ("valid-pin-transition", None),
        ("missing-first-pin", Some(("pin_missing", 0))),
        ("missing-case-created-pin", Some(("pin_missing", 1))),
        ("migration-without-opening-pin", Some(("pin_missing", 0))),
        ("malformed-pin-with-cbor-metadata", Some(("pin_invalid", 0))),
        (
            "backwards-envelope-lineage",
            Some(("pin_transition_invalid", 1)),
        ),
        (
            "incompatible-envelope-lineage",
            Some(("pin_transition_invalid", 1)),
        ),
    ];
    for (name, expected) in cases {
        let bytes = std::fs::read(root.join(format!("{name}.cbor"))).unwrap();
        let rows: Vec<(String, ciborium::Value, ciborium::Value)> =
            ciborium::from_reader(bytes.as_slice()).unwrap();
        let events: Vec<_> = rows
            .into_iter()
            .map(|(event_type, hash, payload)| DomainEvent {
                event_type,
                canonical_event_hash: hash.as_bytes().unwrap().as_slice().try_into().unwrap(),
                payload: Some(payload.into_bytes().unwrap()),
                authored_at: TrellisTimestamp {
                    seconds: 0,
                    nanos: 0,
                },
            })
            .collect();
        let findings = WosRecordValidator.validate_events(&events);
        let actual: Vec<_> = findings
            .iter()
            .map(|finding| {
                assert_eq!(finding.severity, Severity::Failure, "{name}");
                (finding.kind.as_str(), finding.event_hash.unwrap()[0])
            })
            .collect();
        assert_eq!(actual, expected.into_iter().collect::<Vec<_>>(), "{name}");
    }
}

#[test]
fn signed_archives_bind_the_case_pin_mirror_and_historical_libraries() {
    let root = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../../fixtures/vectors");
    for (kind, name, expected) in [
        ("export", "007-intake-handoffs-public-create", None),
        (
            "export",
            "013-intake-handoffs-public-create-empty-outputs",
            Some((true, "intake_payload_invalid")),
        ),
        ("export", "016-assembled-five-events", None),
        ("export", "017-assembled-eight-events", None),
        ("pin", "pre-pin-public-intake-007", None),
        ("pin", "valid-migration", None),
        (
            "pin",
            "mirror-without-event-pins",
            Some((true, "pin_missing")),
        ),
        (
            "pin",
            "tampered-pin-mirror",
            Some((false, "manifest_signature_invalid")),
        ),
        (
            "pin",
            "missing-pin-mirror",
            Some((true, "pin_mirror_missing")),
        ),
        (
            "pin",
            "mismatched-pin-mirror",
            Some((true, "pin_mirror_mismatch")),
        ),
        (
            "pin",
            "missing-semantics-member",
            Some((false, "historical_semantics_missing")),
        ),
        (
            "pin",
            "tampered-semantics-member",
            Some((false, "historical_semantics_digest_mismatch")),
        ),
        (
            "pin",
            "resealed-semantics-member",
            Some((true, "pin_mirror_mismatch")),
        ),
        (
            "pin",
            "missing-migration-mirror",
            Some((true, "pin_mirror_mismatch")),
        ),
        (
            "pin",
            "missing-migration-semantics",
            Some((false, "historical_semantics_missing")),
        ),
    ] {
        let path = if kind == "export" {
            root.join(format!("export/{name}/expected-export.zip"))
        } else {
            root.join(format!("wos-case-pins/exports/{name}.zip"))
        };
        let zip = std::fs::read(path).unwrap();
        let report = trellis_verify_wos::verify_export_zip(&zip);
        match expected {
            None => {
                assert!(report.trellis.integrity_verified, "{name}: {report:?}");
                assert!(report.relying_party_valid(), "{name}: {report:?}");
                assert!(
                    report
                        .wos_findings
                        .iter()
                        .all(|entry| !entry.kind.starts_with("pin_")),
                    "{name}: {report:?}"
                );
            }
            Some((substrate_valid, failure)) => {
                assert!(!report.relying_party_valid(), "{name}: {report:?}");
                assert_eq!(
                    report.trellis.integrity_verified, substrate_valid,
                    "{name}: {report:?}"
                );
                assert!(
                    report
                        .trellis
                        .event_failures
                        .iter()
                        .any(|entry| entry.kind.as_str() == failure)
                        || report
                            .wos_findings
                            .iter()
                            .any(|entry| entry.kind == failure
                                && entry.severity == Severity::Failure),
                    "{name}: {report:?}",
                );
            }
        }
    }
}

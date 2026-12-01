//! ADR 0071 case-open pins and migration transitions.

#![forbid(unsafe_code)]

use std::collections::BTreeMap;
use std::fmt::Write as _;

use integrity_cbor::{
    Value, decode_cbor_value, encode_canonical_cbor_value, map_lookup_optional_value,
};
use integrity_verify::trellis::{DomainEvent, DomainExport, DomainFinding, Severity};
use trellis_types::{
    CASE_PINS_EXPORT_EXTENSION, CaseOpenPin, CasePinExport, MigrationPinChangedPayload,
};
use wos_events::{NativeProvenanceEvent, WOS_NATIVE_PROVENANCE_EVENT_LITERAL};

pub const PIN_MISSING: &str = "pin_missing";
pub const PIN_MUTATION_REJECTED: &str = "pin_mutation_rejected";
pub const PIN_INVALID: &str = "pin_invalid";
pub const PIN_TRANSITION_INVALID: &str = "pin_transition_invalid";
pub const WOS_MIGRATION_PIN_CHANGED_EVENT_TYPE: &str = "wos.kernel.migration_pin_changed";

fn authored_payload(payload: &[u8]) -> Option<Value> {
    serde_json::from_slice::<serde_json::Value>(payload)
        .ok()
        .and_then(|value| Value::serialized(&value).ok())
        .or_else(|| decode_cbor_value(payload).ok())
}

fn event_pin_payload(event: &DomainEvent) -> Option<Value> {
    let payload = event.payload.as_deref()?;
    if event.event_type == WOS_NATIVE_PROVENANCE_EVENT_LITERAL {
        // Only the owning schema may make a wrapped record count as evidence.
        let native = NativeProvenanceEvent::from_dcbor_slice(payload).ok()?;
        return Value::serialized(native.record()).ok();
    }
    authored_payload(payload)
}

fn authored_field<'a>(record: &'a Value, key: &str) -> Option<&'a Value> {
    map_lookup_optional_value(record.as_map()?, key)
}

fn read_pin(payload: &Value, wos_record: bool) -> Result<Option<CaseOpenPin>, &'static str> {
    let inline = authored_field(payload, "pin");
    let data = authored_field(payload, "data");
    if inline.is_some() && (wos_record || data.is_some()) {
        return Err("a WOS provenance pin must be carried in data.pin");
    }
    inline
        .or_else(|| authored_field(data?, "pin"))
        .map(|value| {
            let pin: CaseOpenPin = serde_json::to_value(value)
                .and_then(serde_json::from_value)
                .map_err(|_| "malformed case pin")?;
            pin.validate()?;
            Ok(pin)
        })
        .transpose()
}

/// Extracts a well-formed pin from an authored payload.
pub fn extract_pin(payload: &[u8]) -> Option<CaseOpenPin> {
    read_pin(&authored_payload(payload)?, false).ok().flatten()
}

/// Parses a WOS migration record's authored data.
pub fn parse_migration_pin_changed(
    payload: &[u8],
) -> Result<MigrationPinChangedPayload, &'static str> {
    let value = authored_payload(payload).ok_or("missing or unreadable migration payload")?;
    parse_migration_data(&value)
}

fn parse_migration_data(payload: &Value) -> Result<MigrationPinChangedPayload, &'static str> {
    authored_field(payload, "data")
        .and_then(|data| {
            serde_json::to_value(data)
                .and_then(serde_json::from_value)
                .ok()
        })
        .ok_or("payload is not a valid MigrationPinChanged record")
}

fn next_pin(
    active: Option<&CaseOpenPin>,
    payload: Option<&Value>,
) -> Result<CaseOpenPin, &'static str> {
    let active = active.ok_or("MigrationPinChanged requires a valid active case pin")?;
    let payload = payload.ok_or("missing or unreadable migration payload")?;
    let record = parse_migration_data(payload)?;
    if let Some(pin) = read_pin(payload, true)?
        && &pin != active
    {
        return Err("migration event pin differs from active case pin");
    }
    if record.authorizing_actor_id.trim().is_empty()
        || record.authority_basis.value().trim().is_empty()
        || record.migration_rationale.trim().is_empty()
    {
        return Err("MigrationPinChanged requires actor, authority basis, and rationale");
    }
    let prior = CaseOpenPin::from(record.prior_pin_set);
    if &prior != active {
        return Err("MigrationPinChanged priorPinSet does not match active case pin");
    }
    let next = CaseOpenPin::from(record.new_pin_set);
    next.validate()?;
    if next.trellis.envelope_phase()? < active.trellis.envelope_phase()? {
        return Err("MigrationPinChanged cannot move to an earlier Trellis envelope phase");
    }
    Ok(next)
}

type PinHistory = (CaseOpenPin, Vec<([u8; 32], CaseOpenPin)>);

fn inspect_case_pins(
    events: &[DomainEvent],
    mut pin_enabled: bool,
) -> (Option<PinHistory>, Vec<DomainFinding>) {
    let mut findings = Vec::new();
    let mut open = None;
    let mut active = None;
    let mut migrations = Vec::new();
    let mut unpinned_case_created = Vec::new();

    for (index, event) in events.iter().enumerate() {
        let mut fail = |kind, detail| {
            findings.push(DomainFinding::new(
                kind,
                Some(event.canonical_event_hash),
                Severity::Failure,
                detail,
            ));
        };
        let payload = event_pin_payload(event);
        let case_created = event.event_type == crate::event_types::wos_case_created_event_type();
        if event.event_type == WOS_MIGRATION_PIN_CHANGED_EVENT_TYPE {
            pin_enabled = true;
            if index == 0 {
                fail(PIN_MISSING, "first anchored case event requires a case pin");
                continue;
            }
            match next_pin(active.as_ref(), payload.as_ref()) {
                Ok(pin) => {
                    migrations.push((event.canonical_event_hash, pin.clone()));
                    active = Some(pin);
                }
                Err(detail) => fail(PIN_TRANSITION_INVALID, detail),
            }
            continue;
        }

        match payload.as_ref().map_or(Ok(None), |record| {
            read_pin(record, event.event_type.starts_with("wos."))
        }) {
            Ok(Some(pin)) => {
                pin_enabled = true;
                if index == 0 {
                    open = Some(pin.clone());
                    active = Some(pin);
                } else if active.as_ref().is_some_and(|current| current != &pin) {
                    fail(
                        PIN_MUTATION_REJECTED,
                        "event pin differs from active case pin",
                    );
                }
            }
            Ok(None) if case_created => unpinned_case_created.push(event.canonical_event_hash),
            Err(detail) => {
                pin_enabled = true;
                fail(PIN_INVALID, detail);
            }
            Ok(None) => {}
        }
    }

    if pin_enabled {
        findings.extend(unpinned_case_created.into_iter().map(|hash| {
            DomainFinding::new(
                PIN_MISSING,
                Some(hash),
                Severity::Failure,
                "case_created requires a readable case pin",
            )
        }));
        let first_hash = events.first().map(|event| event.canonical_event_hash);
        if open.is_none()
            && !findings
                .iter()
                .any(|finding| finding.event_hash == first_hash)
        {
            findings.insert(
                0,
                DomainFinding::new(
                    PIN_MISSING,
                    first_hash,
                    Severity::Failure,
                    "first anchored case event requires a case pin",
                ),
            );
        }
    }
    (open.map(|pin| (pin, migrations)), findings)
}

/// Verifies case pin continuity in anchored chain order.
pub(crate) fn validate_pin_semantics(events: &[DomainEvent]) -> Vec<DomainFinding> {
    inspect_case_pins(events, false).1
}

const FORMSPEC_RESPONSE_V1: &[u8] =
    include_bytes!("../../../trellis-py/src/trellis_py/semantics/formspec-response-1.md");
const WOS_WORKFLOW_V1: &[u8] =
    include_bytes!("../../../trellis-py/src/trellis_py/semantics/wos-workflow-1.md");
const TRELLIS_PHASE_1: &[u8] =
    include_bytes!("../../../trellis-py/src/trellis_py/semantics/trellis-phase-1.md");

fn semantics_path(spec: &str, version: &str) -> String {
    let mut path = format!("semantics/{spec}@");
    for byte in version.bytes() {
        if byte.is_ascii_alphanumeric() || b"._-".contains(&byte) {
            path.push(char::from(byte));
        } else {
            let _ = write!(path, "%{byte:02X}");
        }
    }
    path.push_str("/replay.md");
    path
}

/// Derives the signed case pin history and its offline libraries.
///
/// # Errors
/// Refuses invalid authored pin history and unsupported historical libraries.
pub fn derive_case_pin_export(
    events: &[DomainEvent],
) -> Result<Option<CasePinExport>, DomainFinding> {
    collect_case_pin_export(events, false)
}

fn collect_case_pin_export(
    events: &[DomainEvent],
    mirror_declared: bool,
) -> Result<Option<CasePinExport>, DomainFinding> {
    let (history, findings) = inspect_case_pins(events, mirror_declared);
    if let Some(finding) = findings.into_iter().next() {
        return Err(finding);
    }
    let Some((open_pin, migrations)) = history else {
        return Ok(None);
    };
    let first_hash = events.first().map(|event| event.canonical_event_hash);
    let mut semantics = BTreeMap::new();
    for (event_hash, pin) in std::iter::once((first_hash, &open_pin))
        .chain(migrations.iter().map(|(hash, pin)| (Some(*hash), pin)))
    {
        let wos = pin.wos.wos_workflow_version.as_str();
        let trellis = pin.trellis.envelope_version.as_str();
        if !matches!(wos, "1.0" | "1.0.0") || trellis != "phase-1" {
            return Err(DomainFinding::new(
                "pin_semantics_unsupported",
                event_hash,
                Severity::Failure,
                format!("no offline verification library for WOS {wos} and Trellis {trellis}"),
            ));
        }
        for (spec, version, bytes) in [
            (
                "formspec",
                pin.formspec.definition_version.as_str(),
                FORMSPEC_RESPONSE_V1,
            ),
            ("wos", wos, WOS_WORKFLOW_V1),
            ("trellis", trellis, TRELLIS_PHASE_1),
        ] {
            semantics
                .entry(semantics_path(spec, version))
                .or_insert_with(|| bytes.to_vec());
        }
    }
    Ok(Some(CasePinExport {
        open_pin,
        migrations,
        semantics,
    }))
}

pub(crate) fn validate_pin_export(export: &DomainExport<'_>) -> Option<DomainFinding> {
    let actual = export.manifest_extensions.get(CASE_PINS_EXPORT_EXTENSION);
    // Event validation already reports continuity failures. Only emit an extra
    // failure here when the manifest itself declared the pin-enabled profile.
    let expected = match derive_case_pin_export(export.events) {
        Ok(Some(expected)) => expected,
        Ok(None) if actual.is_some() => return collect_case_pin_export(export.events, true).err(),
        Ok(None) => return None,
        Err(finding) if finding.kind == "pin_semantics_unsupported" => return Some(finding),
        Err(_) => return None,
    };
    let failure = |kind, detail| DomainFinding::new(kind, None, Severity::Failure, detail);
    let Some(actual) = actual else {
        return Some(failure(
            "pin_mirror_missing",
            "governed export requires a signed case pin mirror",
        ));
    };
    let Ok(expected_bytes) = expected
        .manifest_extension()
        .and_then(|value| encode_canonical_cbor_value(&value).map_err(|err| err.to_string()))
    else {
        return Some(failure(
            "pin_mirror_invalid",
            "case pin mirror could not be encoded",
        ));
    };
    if actual != &expected_bytes {
        return Some(failure(
            "pin_mirror_mismatch",
            "signed case pins or semantics digests differ from ledger-derived values",
        ));
    }
    for (path, bytes) in expected.semantics {
        if export.members.get(&path) != Some(&bytes) {
            return Some(failure(
                "pin_semantics_member_mismatch",
                "inline historical semantics differ from the embedded library",
            ));
        }
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;
    use integrity_verify::trellis::TrellisTimestamp;
    use stack_common_typeid::testing::fixture_minter;
    use wos_events::{ProvenanceKind, ProvenanceRecord};

    fn make_event(event_type: &str, payload: serde_json::Value, hash_byte: u8) -> DomainEvent {
        DomainEvent {
            event_type: event_type.to_string(),
            payload: Some(serde_json::to_vec(&payload).unwrap()),
            canonical_event_hash: [hash_byte; 32],
            authored_at: TrellisTimestamp {
                seconds: 1700000000,
                nanos: 0,
            },
        }
    }

    fn sample_pin(def_ver: &str) -> CaseOpenPin {
        CaseOpenPin::new(def_ver, "1.0.0", "phase-1", "complete")
    }

    #[test]
    fn authored_generic_opening_pin_is_admitted_only_in_the_native_wrapper() {
        let pin = sample_pin("1.0.0");
        let mut record = ProvenanceRecord::blank(&fixture_minter(), ProvenanceKind::OnEntry);
        record.timestamp = "2026-10-13T00:00:00Z".into();
        record.audit_layer = Some("facts".into());
        record.definition_version = Some("1.0.0".into());
        record.data = Some(serde_json::json!({"pin": pin}));
        let wrapper = NativeProvenanceEvent::from_record(&record).unwrap().payload().clone();
        let mut opened = make_event(WOS_NATIVE_PROVENANCE_EVENT_LITERAL, serde_json::Value::Null, 1);
        opened.payload = Some(encode_canonical_cbor_value(&Value::serialized(&wrapper).unwrap()).unwrap());
        let case_created = make_event(
            crate::event_types::wos_case_created_event_type(),
            serde_json::json!({"data": {"pin": pin}}),
            2,
        );
        let mut events = [opened, case_created];
        assert_eq!(derive_case_pin_export(&events).unwrap().unwrap().open_pin, pin);
        assert!(validate_pin_semantics(&events).is_empty());

        let mut altered = wrapper.clone();
        altered["record"]["data"]["pin"] = serde_json::to_value(sample_pin("2.0.0")).unwrap();
        events[0].payload = Some(encode_canonical_cbor_value(&Value::serialized(&altered).unwrap()).unwrap());
        assert_eq!(derive_case_pin_export(&events).unwrap_err().kind, PIN_MUTATION_REJECTED);

        let mut malformed = wrapper;
        malformed["record"]["id"] = serde_json::json!("unregistered");
        events[0].payload = Some(encode_canonical_cbor_value(&Value::serialized(&malformed).unwrap()).unwrap());
        assert_eq!(derive_case_pin_export(&events).unwrap_err().kind, PIN_MISSING);

        events[0].payload = Some(encode_canonical_cbor_value(
            &Value::serialized(&serde_json::json!({"data": {"pin": pin}})).unwrap(),
        ).unwrap());
        assert_eq!(derive_case_pin_export(&events).unwrap_err().kind, PIN_MISSING);
    }

    fn migration(prior: &CaseOpenPin, new: &CaseOpenPin) -> serde_json::Value {
        let flatten = |pin: &CaseOpenPin| {
            serde_json::json!({
                "formspec.definitionVersion": pin.formspec.definition_version,
                "wos.$wosWorkflowVersion": pin.wos.wos_workflow_version,
                "trellis.envelopeVersion": pin.trellis.envelope_version,
                "trellis.conformanceClass": pin.trellis.conformance_class,
            })
        };
        serde_json::json!({
            "data": {
                "priorPinSet": flatten(prior),
                "newPinSet": flatten(new),
                "authorityBasis": {"kind": "uri", "value": "urn:policy:migrate"},
                "authorizingActorId": "actor:director",
                "migrationRationale": "Routine definition upgrade",
            }
        })
    }

    #[test]
    fn pin_cbor_boundaries_refuse_duplicate_keys_and_trailing_bytes() {
        let pin = sample_pin("1.0.0");
        let fixtures = [
            serde_json::json!({"pin": pin}),
            migration(&pin, &sample_pin("2.0.0")),
        ];
        for (index, fixture) in fixtures.iter().enumerate() {
            let accepted = |bytes: &[u8]| {
                if index == 0 {
                    extract_pin(bytes).is_some()
                } else {
                    parse_migration_pin_changed(bytes).is_ok()
                }
            };
            let mut bytes = Vec::new();
            ciborium::into_writer(fixture, &mut bytes).unwrap();
            assert!(accepted(&bytes));
            let value = integrity_cbor::decode_cbor_value(&bytes).unwrap();
            bytes.push(0);
            assert!(!accepted(&bytes));
            for nested in [false, true] {
                let mut changed = value.clone();
                let ciborium::Value::Map(fields) = &mut changed else {
                    panic!("map")
                };
                if nested {
                    fields.push((
                        ciborium::Value::Text("unknown".into()),
                        ciborium::Value::Map(vec![
                            (ciborium::Value::Text("key".into()), ciborium::Value::Null),
                            (ciborium::Value::Text("key".into()), ciborium::Value::Null),
                        ]),
                    ));
                } else {
                    fields.push(fields[0].clone());
                }
                let mut bytes = Vec::new();
                ciborium::into_writer(&changed, &mut bytes).unwrap();
                assert!(!accepted(&bytes));
            }
        }
    }

    #[test]
    fn test_pin_set_on_case_open_is_valid() {
        let pin = sample_pin("1.0.0");
        let open_event = make_event(
            "wos.kernel.case_created",
            serde_json::json!({
                "id": "prov-1",
                "data": {"pin": pin},
                "actorId": "staff"
            }),
            1,
        );
        let subsequent_event = make_event(
            "wos.kernel.intake_accepted",
            serde_json::json!({
                "id": "prov-2",
                "actorId": "staff"
            }),
            2,
        );

        let findings = validate_pin_semantics(&[open_event, subsequent_event]);
        assert!(
            findings.is_empty(),
            "valid pin-set must have 0 findings: {:?}",
            findings
        );
    }

    #[test]
    fn test_pin_mutation_without_migration_record_is_rejected() {
        let pin1 = sample_pin("1.0.0");
        let pin2 = sample_pin("2.0.0"); // Mutated definition version

        let open_event = make_event(
            "wos.kernel.case_created",
            serde_json::json!({
                "id": "prov-1",
                "data": {"pin": pin1},
                "actorId": "staff"
            }),
            1,
        );
        // Subsequent event illicitly carries a different pin without MigrationPinChanged!
        let mutated_event = make_event(
            "wos.kernel.signature_affirmation",
            serde_json::json!({
                "id": "prov-2",
                "data": {"pin": pin2},
                "actorId": "staff"
            }),
            2,
        );

        let findings = validate_pin_semantics(&[open_event, mutated_event]);
        assert_eq!(findings.len(), 1);
        assert_eq!(findings[0].kind, PIN_MUTATION_REJECTED);
        assert_eq!(findings[0].severity, Severity::Failure);
    }

    #[test]
    fn test_valid_pin_transition_under_migration_pin_changed() {
        let pin_v1 = sample_pin("1.0.0");
        let pin_v2 = sample_pin("2.0.0");

        let open_event = make_event(
            "wos.kernel.case_created",
            serde_json::json!({
                "id": "prov-1",
                "data": {"pin": pin_v1},
                "actorId": "staff"
            }),
            1,
        );

        // Valid MigrationPinChanged transition
        let migration_event = make_event(
            WOS_MIGRATION_PIN_CHANGED_EVENT_TYPE,
            migration(&pin_v1, &pin_v2),
            2,
        );

        // Subsequent event under new pin v2 is now valid!
        let post_migration_event = make_event(
            "wos.kernel.signature_affirmation",
            serde_json::json!({
                "id": "prov-3",
                "data": {"pin": pin_v2},
                "actorId": "staff"
            }),
            3,
        );

        let findings = validate_pin_semantics(&[open_event, migration_event, post_migration_event]);
        assert!(
            findings.is_empty(),
            "valid pin transition must have 0 findings: {:?}",
            findings
        );
    }

    #[test]
    fn test_invalid_migration_transition_with_mismatching_prior_pin() {
        let pin_v1 = sample_pin("1.0.0");
        let wrong_prior = sample_pin("0.9.0");
        let pin_v2 = sample_pin("2.0.0");

        let open_event = make_event(
            "wos.kernel.case_created",
            serde_json::json!({
                "id": "prov-1",
                "data": {"pin": pin_v1},
                "actorId": "staff"
            }),
            1,
        );

        // Transition claims wrong prior pin
        let migration_event = make_event(
            WOS_MIGRATION_PIN_CHANGED_EVENT_TYPE,
            migration(&wrong_prior, &pin_v2),
            2,
        );

        let findings = validate_pin_semantics(&[open_event, migration_event]);
        assert_eq!(findings.len(), 1);
        assert_eq!(findings[0].kind, PIN_TRANSITION_INVALID);
    }

    #[test]
    fn test_malformed_pin_missing_dimension_is_rejected() {
        // Missing conformanceClass
        let malformed_pin = serde_json::json!({
            "formspec": { "definitionVersion": "1.0.0" },
            "wos": { "$wosWorkflowVersion": "1.0.0" },
            "trellis": { "envelopeVersion": "phase-1", "conformanceClass": "" }
        });

        let open_event = make_event(
            "wos.kernel.case_created",
            serde_json::json!({
                "id": "prov-1",
                "data": {"pin": malformed_pin},
                "actorId": "staff"
            }),
            1,
        );

        let findings = validate_pin_semantics(&[open_event]);
        assert_eq!(findings.len(), 1);
        assert_eq!(findings[0].kind, PIN_INVALID);
    }
}

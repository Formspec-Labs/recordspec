from pathlib import Path

import cbor2
import pytest

from trellis_py.verify_wos import _validate_case_pins, verify_export_zip


VECTORS = Path(__file__).resolve().parents[2] / "fixtures/vectors/wos-case-pins"


@pytest.mark.parametrize(
    ("name", "expected"),
    [
        ("pin-set", []),
        ("pin-mutation-rejected", [("pin_mutation_rejected", 1)]),
        ("valid-pin-transition", []),
        ("missing-first-pin", [("pin_missing", 0)]),
        ("missing-case-created-pin", [("pin_missing", 1)]),
        ("migration-without-opening-pin", [("pin_missing", 0)]),
        ("malformed-pin-with-cbor-metadata", [("pin_invalid", 0)]),
        ("backwards-envelope-lineage", [("pin_transition_invalid", 1)]),
        ("incompatible-envelope-lineage", [("pin_transition_invalid", 1)]),
    ],
)
def test_shared_case_pin_vectors(name, expected):
    events = cbor2.loads((VECTORS / f"{name}.cbor").read_bytes())
    findings = _validate_case_pins(events)
    assert all(finding.severity == "failure" for finding in findings)
    assert [(finding.kind, finding.event_hash[0]) for finding in findings] == expected


@pytest.mark.parametrize(
    ("name", "expected"),
    [
        ("pre-pin-public-intake-007", None),
        ("valid-migration", None),
        ("mirror-without-event-pins", (True, "pin_missing")),
        ("tampered-pin-mirror", (False, "manifest_signature_invalid")),
        ("missing-pin-mirror", (True, "pin_mirror_missing")),
        ("mismatched-pin-mirror", (True, "pin_mirror_mismatch")),
        ("missing-semantics-member", (False, "historical_semantics_missing")),
        ("tampered-semantics-member", (False, "historical_semantics_digest_mismatch")),
        ("resealed-semantics-member", (True, "pin_mirror_mismatch")),
        ("missing-migration-mirror", (True, "pin_mirror_mismatch")),
        ("missing-migration-semantics", (False, "historical_semantics_missing")),
    ],
)
def test_signed_case_pin_archives(name, expected):
    archive = (VECTORS / "exports" / f"{name}.zip").read_bytes()
    report = verify_export_zip(archive)
    if expected is None:
        assert report.integrity_verified
        assert report.trellis.integrity_verified
        assert not any(entry.kind.startswith("pin_") for entry in report.wos_findings)
        return
    substrate_valid, failure = expected
    assert not report.integrity_verified
    assert report.trellis.integrity_verified == substrate_valid
    assert failure in (
        {entry.kind for entry in report.trellis.event_failures}
        | {entry.kind for entry in report.wos_findings if entry.severity == "failure"}
    )


@pytest.mark.parametrize(("name", "failures"), [
    ("007-intake-handoffs-public-create", set()),
    ("013-intake-handoffs-public-create-empty-outputs", {"intake_payload_invalid"}),
    ("016-assembled-five-events", set()),
    ("017-assembled-eight-events", set()),
])
def test_governed_and_historical_phase_one_exports_verify(name, failures):
    archive = (VECTORS.parent / "export" / name / "expected-export.zip").read_bytes()
    report = verify_export_zip(archive)
    assert report.trellis.integrity_verified
    assert {entry.kind for entry in report.wos_findings if entry.severity == "failure"} == failures
    assert report.integrity_verified == (not failures)

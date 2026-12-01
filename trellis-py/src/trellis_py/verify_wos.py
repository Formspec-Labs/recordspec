"""WOS-domain verification composed with Trellis Core verification.

`trellis_py.verify` is the byte-integrity verifier. This module owns WOS
record semantics that depend on WOS event names, WOS record shapes, or
WOS-specific catalog interpretation.
"""

from __future__ import annotations

import hashlib
import json
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Callable, Iterable, Optional

import cbor2

from trellis_py import native_provenance, source_content
from trellis_py import verify as core
from trellis_py._cbor_canonical import (
    CanonicalCborError,
    encode_canonical_cbor_value,
)
from trellis_py._cbor_strict import (
    CborStrictError,
    reject_duplicate_canonical_map_keys,
)


SIGNATURE_EXPORT_EXTENSION = "trellis.export.signature-affirmations.v1"
INTAKE_EXPORT_EXTENSION = "trellis.export.intake-handoffs.v1"
OPEN_CLOCKS_EXPORT_EXTENSION = "trellis.export.open-clocks.v1"
OPEN_CLOCKS_MEMBER = "open-clocks.json"
SIGNED_ACTS_EXPORT_EXTENSION = "trellis.export.signed-acts.v1"
SIGNED_ACTS_MEMBER = "066-signed-acts.cbor"
SIGNED_ACTS_DERIVATION_RULE_V1 = "signed-act-projection-wos-formspec-v1"
SIGNED_ACTS_DERIVATION_RULE_V2 = "signed-act-projection-wos-formspec-v2"
SIGNED_ACTS_DERIVATION_RULE = SIGNED_ACTS_DERIVATION_RULE_V1
FALLBACK_ACT_ID_DERIVATION_RULE = "signed-act-projection-act-id-v1"
# 068 signed-acts manifest extension + member — substrate-anchored proof of
# which signed-act events landed in the export. Mirror of Rust constants at
# `trellis/crates/trellis-verify-wos/src/signed_acts.rs:29-33` (Task A7).
SIGNED_ACTS_MANIFEST_MEMBER = "068-signed-acts-manifest.cbor"
SIGNED_ACTS_MANIFEST_EXPORT_EXTENSION = "trellis.export.signed-acts.manifest.v1"
SIGNED_ACTS_MANIFEST_DERIVATION_RULE_V1 = "signed-acts-manifest-v1"
POLICY_CLOSURE_EXPORT_EXTENSION = "trellis.export.policy-closure.v1"
POLICY_CLOSURE_MEMBER = "067-policy-closure.cbor"
POLICY_CLOSURE_SCHEMA_VERSION = 1
REQUIRED_POLICY_CLOSURE_ARTIFACT_KINDS = {
    "formspec.signing-intent-registry.v1",
    "formspec.signature-method-registry.v1",
    "wos.signature-posture-floors.v1",
    "wos.signer-authority-shape.v1",
    "wos.identity-proofing-primitives.v1",
    "wos.signature-defaults.v1",
    "wos.signature-deny-rules.v1",
    "wos.signature-tombstones.v1",
}
WOS_SIGNATURE_AFFIRMATION_EVENT_TYPE = "wos.kernel.signature_affirmation"
WOS_SIGNATURE_ADMISSION_FAILED_EVENT_TYPE = "wos.kernel.signature_admission_failed"
WOS_INTAKE_ACCEPTED_EVENT_TYPE = "wos.kernel.intake_accepted"
WOS_CASE_CREATED_EVENT_TYPE = "wos.kernel.case_created"
WOS_IDENTITY_ATTESTATION_EVENT_TYPE = "wos.assurance.identity_attestation"
WOS_OPERATOR_URI_PREFIX = "urn:wos:operator:"
WOS_GOVERNANCE_DETERMINATION_PREFIX = "wos.governance.determination"
WOS_GOVERNANCE_DETERMINATION_RESCINDED_EVENT_TYPE = (
    "wos.governance.determination_rescinded"
)
WOS_GOVERNANCE_REINSTATED_EVENT_TYPE = "wos.governance.reinstated"
WOS_GOVERNANCE_CLOCK_STARTED_EVENT_TYPE = "wos.governance.clock_started"
WOS_GOVERNANCE_CLOCK_RESOLVED_EVENT_TYPE = "wos.governance.clock_resolved"
CLOCK_RESOLUTION_PAUSED = "paused"


@dataclass
class WosFinding:
    kind: str
    event_hash: Optional[bytes]
    severity: str
    detail: str


@dataclass
class RelyingPartyVerdict:
    cryptographic_integrity: str
    projection_integrity: str
    domain_admissibility: str
    relying_party_result: str
    blocking_reasons: list[str] = field(default_factory=list)


@dataclass
class DomainReport:
    findings: list[WosFinding] = field(default_factory=list)


@dataclass
class LayeredVerificationReport:
    verdict: RelyingPartyVerdict
    substrate: core.VerificationReport
    domain: DomainReport


@dataclass
class WosVerificationReport:
    trellis: core.VerificationReport
    wos_findings: list[WosFinding] = field(default_factory=list)

    @property
    def substrate(self) -> core.VerificationReport:
        return self.trellis

    @property
    def domain(self) -> DomainReport:
        return DomainReport(list(self.wos_findings))

    @property
    def verdict(self) -> RelyingPartyVerdict:
        return _verdict_from_parts(self.trellis, self.wos_findings)

    @property
    def layered_report(self) -> LayeredVerificationReport:
        return LayeredVerificationReport(self.verdict, self.trellis, self.domain)

    @property
    def integrity_verified(self) -> bool:
        return self.verdict.relying_party_result == "valid"


def _verdict_from_parts(
    substrate: core.VerificationReport, findings: list[WosFinding]
) -> RelyingPartyVerdict:
    cryptographic_integrity = (
        "pass"
        if substrate.structure_verified and substrate.integrity_verified
        else "fail"
    )
    substrate_ok = cryptographic_integrity == "pass"
    projection_integrity = (
        "indeterminate"
        if not substrate_ok
        else "fail"
        if any(
            finding.severity == "failure" and _is_projection_finding(finding)
            for finding in findings
        )
        else "pass"
    )
    domain_admissibility = (
        "indeterminate"
        if not substrate_ok
        else "fail"
        if any(
            finding.severity == "failure" and not _is_projection_finding(finding)
            for finding in findings
        )
        else "pass"
    )
    blocking_reasons: list[str] = []
    if cryptographic_integrity == "fail":
        blocking_reasons.append("substrate_integrity")
    if projection_integrity == "fail":
        # Mirrors Rust `RelyingPartyVerdict::from_parts` at
        # `integrity-stack/crates/integrity-verify/src/trellis/validator.rs:115-133`:
        # the structural-shape kinds land as `projection_mismatch`; everything
        # else in the projection bucket (currently only `signed_acts_render_drift`,
        # which is advisory and cannot reach this branch) is `projection_integrity`.
        reason = (
            "projection_mismatch"
            if any(
                finding.kind
                in {
                    "missing_signed_acts_catalog",
                    "signed_acts_catalog_digest_mismatch",
                    "signed_acts_catalog_invalid",
                    "signed_acts_catalog_unbound",
                }
                for finding in findings
            )
            else "projection_integrity"
        )
        blocking_reasons.append(reason)
    if domain_admissibility == "fail":
        blocking_reasons.append("domain_admissibility")
    if (
        not blocking_reasons
        and cryptographic_integrity == "pass"
        and projection_integrity == "pass"
        and domain_admissibility == "pass"
    ):
        relying_party_result = "valid"
    elif blocking_reasons:
        relying_party_result = "invalid"
    else:
        relying_party_result = "indeterminate"
    return RelyingPartyVerdict(
        cryptographic_integrity,
        projection_integrity,
        domain_admissibility,
        relying_party_result,
        blocking_reasons,
    )


def _is_projection_finding(finding: WosFinding) -> bool:
    """Classifies a WOS finding as a projection finding (advisory-eligible)
    rather than a substrate-damage / declaration-violation finding (blocking).

    Mirrors Rust `is_projection_finding` at
    `integrity-stack/crates/integrity-verify/src/trellis/validator.rs:288-297`.

    The structural-shape kinds (`missing_signed_acts_catalog`,
    `signed_acts_catalog_*`) are retained here for relying-party verdict
    compatibility — they route to `projection_mismatch` blocking-reason but
    are still substrate-shape failures emitted with severity=failure.
    `signed_acts_render_drift` is the only true advisory member.

    The five 068 `signed_acts_manifest_*` kinds are NOT projection findings —
    they signal substrate damage / declaration violation of the
    substrate-anchored signed-acts proof and MUST surface under
    `domain_admissibility`.
    """
    return finding.kind in {
        "missing_signed_acts_catalog",
        "signed_acts_catalog_digest_mismatch",
        "signed_acts_catalog_invalid",
        "signed_acts_catalog_unbound",
        "signed_acts_render_drift",
    }


_AUTHORITY_ROW_FIELDS = frozenset(
    {"authority", "publicKey", "authorityClass", "allowedPurpose", "validFrom", "validUntil"}
)
_AUTHORITY_PURPOSES = frozenset({core.CERTIFICATE_EVENT_EXTENSION, core.CERTIFICATE_V2_EVENT_EXTENSION})


def certificate_authorities_from_json(data: bytes) -> core.CertificateAuthorityRegistry:
    """Load a closed external operator registry; the file must be independently trusted.

    Each row binds an exact authority URI to a public key, class, purpose and
    inclusive completed_at interval. Keys embedded in an export never establish
    trust. Mirrors Rust `trellis_verify_wos::certificate_authorities_from_json`,
    including its serde shape: camelCase fields, no unknown or duplicate
    fields, `publicKey` as 32 byte values, and intervals as [seconds, nanos].

    Raises ValueError for a malformed, duplicate, unknown-purpose or unbounded row.
    """
    if len(data) > 32 * 1024:
        raise ValueError("certificate authority registry exceeds limit")

    def unique_fields(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
        fields = dict(pairs)
        if len(fields) != len(pairs):
            raise ValueError("invalid certificate authority registry: duplicate field")
        return fields

    try:
        rows = json.loads(data, object_pairs_hook=unique_fields)
    except (UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise ValueError(f"invalid certificate authority registry: {exc}") from exc
    if not isinstance(rows, list) or not all(
        isinstance(row, dict) and set(row) == _AUTHORITY_ROW_FIELDS for row in rows
    ):
        raise ValueError("invalid certificate authority registry: row shape")
    if len(rows) > 8:
        raise ValueError("certificate authority registry exceeds row limit")
    registry: core.CertificateAuthorityRegistry = {}
    for row in rows:
        authority = row["authority"]
        key = row["publicKey"]
        valid_from = _authority_instant(row["validFrom"])
        valid_until = _authority_instant(row["validUntil"])
        if (
            not isinstance(authority, str)
            or not authority.strip()
            or len(authority.encode("utf-8")) > 1024
            or not isinstance(key, list)
            or len(key) != 32
            or not all(_json_uint(byte, 0xFF) for byte in key)
            or row["authorityClass"] not in ("prior", "new")
            or row["allowedPurpose"] not in _AUTHORITY_PURPOSES
            or valid_from >= valid_until
        ):
            raise ValueError("invalid certificate authority binding")
        if authority in registry:
            raise ValueError("duplicate certificate authority")
        registry[authority] = core.TrustedCertificateAuthority(
            public_key=bytes(key),
            authority_class=row["authorityClass"],
            allowed_purpose=row["allowedPurpose"],
            valid_from=core.TrellisTimestamp(*valid_from),
            valid_until=core.TrellisTimestamp(*valid_until),
        )
    return registry


def _json_uint(value: Any, maximum: int) -> bool:
    return isinstance(value, int) and not isinstance(value, bool) and 0 <= value <= maximum


def _authority_instant(value: Any) -> tuple[int, int]:
    """A `[seconds, nanos]` pair: a u64 and a u32 whose nanos are below one second."""
    if (
        not isinstance(value, list)
        or len(value) != 2
        or not _json_uint(value[0], 2**64 - 1)
        or not _json_uint(value[1], 999_999_999)
    ):
        raise ValueError("invalid certificate authority binding")
    return value[0], value[1]


def verify_export_zip(
    export_zip: bytes,
    authorities: Optional[core.CertificateAuthorityRegistry] = None,
) -> WosVerificationReport:
    """Strict verification; `authorities` is an externally trusted operator registry."""
    return _verify(export_zip, authorities, publication=False)


@dataclass
class SourceContentPublicationReport:
    """Protected-content publication admission, never final Source readiness.

    Retains substrate and WOS structural findings. It does not open protected
    records or verify their Source signatures; final readers must use the
    owning Source verifiers. Mirrors Rust `SourceContentPublicationReport`.
    """

    report: WosVerificationReport

    @property
    def publication_admitted(self) -> bool:
        return self.report.integrity_verified

    @property
    def substrate(self) -> core.VerificationReport:
        return self.report.trellis

    @property
    def findings(self) -> list[WosFinding]:
        return self.report.wos_findings

    @property
    def blocking_reasons(self) -> list[str]:
        """The verdict's blocking reasons plus each finding's kind and detail."""
        return self.report.verdict.blocking_reasons + [
            f"{finding.kind}: {finding.detail}" for finding in self.report.wos_findings
        ]


def verify_source_content_publication(
    export_zip: bytes,
    authorities: Optional[core.CertificateAuthorityRegistry] = None,
) -> SourceContentPublicationReport:
    """Checks publication structure before independent protected Source verification.

    Select only for an explicitly admitted Source-content publication. Catalog
    rows may carry protected Responses and Source task rows whose content this
    phase never requires. Formal certificate and operator-authority checks,
    native joins, catalogs, clocks and policy closure still run.
    """
    return SourceContentPublicationReport(_verify(export_zip, authorities, publication=True))


def _verify(
    export_zip: bytes,
    authorities: Optional[core.CertificateAuthorityRegistry],
    *,
    publication: bool,
) -> WosVerificationReport:
    trellis = core.verify_export_zip(
        export_zip,
        identity_event_type_admitted=_is_wos_identity_attestation_event_type,
        operator_uri_admitted=_is_wos_operator_uri,
        resolver=WosFormspecResolver(),
        certificate_authorities=authorities,
    )
    if not trellis.structure_verified:
        return WosVerificationReport(trellis)
    try:
        archive, events, payload_blobs, manifest_map, generated_at = _domain_export(
            export_zip
        )
    except core.VerifyError:
        return WosVerificationReport(trellis)

    findings = _validate_events(events, payload_blobs, verify_pins=False)
    findings.extend(
        _validate_export(
            archive,
            events,
            payload_blobs,
            manifest_map,
            generated_at,
            publication=publication,
        )
    )
    return WosVerificationReport(trellis, findings)


def verify_tampered_ledger(
    signing_key_registry: bytes,
    ledger: bytes,
    initial_posture_declaration: Optional[bytes] = None,
    posture_declaration: Optional[bytes] = None,
) -> WosVerificationReport:
    trellis = core.verify_tampered_ledger(
        signing_key_registry,
        ledger,
        initial_posture_declaration,
        posture_declaration,
        identity_event_type_admitted=_is_wos_identity_attestation_event_type,
        operator_uri_admitted=_is_wos_operator_uri,
        resolver=WosFormspecResolver(),
    )
    if not trellis.structure_verified:
        return WosVerificationReport(trellis)
    try:
        events = core._parse_sign1_array(ledger)
    except Exception:  # noqa: BLE001
        events = []
    findings = _validate_events(events, {})
    return WosVerificationReport(trellis, findings)


def _domain_export(
    export_zip: bytes,
) -> tuple[
    dict[str, bytes],
    list[core.ParsedSign1],
    dict[bytes, bytes],
    dict,
    core.TrellisTimestamp,
]:
    archive = core.parse_export_zip(export_zip)
    manifest = core._parse_sign1_bytes(archive["000-manifest.cbor"])
    if manifest.payload is None:
        raise core.VerifyError("manifest payload is detached")
    manifest_payload = core._decode_value(manifest.payload)
    if not isinstance(manifest_payload, dict):
        raise core.VerifyError("manifest payload root is not a map")
    events = core._parse_sign1_array(archive["010-events.cbor"])
    payload_blobs: dict[bytes, bytes] = {}
    for name, blob in archive.items():
        if not name.startswith("060-payloads/") or not name.endswith(".bin"):
            continue
        digest_hex = name[len("060-payloads/") : -len(".bin")]
        try:
            digest = core._hex_decode(digest_hex)
        except core.VerifyError:
            continue
        if len(digest) == 32:
            payload_blobs[digest] = blob
    generated_at = core._map_lookup_timestamp(manifest_payload, "generated_at")
    return archive, events, payload_blobs, manifest_payload, generated_at


def _validate_events(
    events: list[core.ParsedSign1], payload_blobs: dict[bytes, bytes], *, verify_pins: bool = True
) -> list[WosFinding]:
    findings: list[WosFinding] = []
    findings.extend(_validate_rescission_terminality(events))
    findings.extend(_validate_clock_segments(events, payload_blobs))
    findings.extend(_validate_native_provenance(events, payload_blobs))
    if verify_pins:
        findings.extend(_validate_case_pins(_pin_event_rows(events, payload_blobs)))
    return findings


def _pin_event_rows(events, payload_blobs):
    for event in events:
        if (details := _event_details(event)) is not None:
            yield (details.event_type, details.canonical_event_hash,
                   core._readable_payload_bytes(details, payload_blobs))


_PIN_PHASES = ("phase-1", "phase-2", "phase-3", "phase-4")
_PIN_FIELDS = (
    ("formspec", "definitionVersion"),
    ("wos", "$wosWorkflowVersion"),
    ("trellis", "envelopeVersion"),
    ("trellis", "conformanceClass"),
)
_MIGRATION_PIN_CHANGED = "wos.kernel.migration_pin_changed"


def _pin_payload(payload: Optional[bytes]) -> Any:
    if payload is None:
        return None
    try:
        return json.loads(payload.decode("utf-8"))
    except (UnicodeDecodeError, ValueError):
        try:
            reject_duplicate_canonical_map_keys(payload)
            return cbor2.loads(payload)
        except (CborStrictError, cbor2.CBORDecodeError, ValueError):
            return None


def _event_pin_payload(event_type: str, payload: Optional[bytes]) -> Any:
    if event_type != native_provenance.EVENT_TYPE:
        return _pin_payload(payload)
    if payload is None:
        return None
    try:
        return native_provenance.parse_native_record(payload)
    except core.VerifyError:
        # Native provenance validation reports the malformed wrapper separately.
        return None


def _pin_dimensions(value: Any, *, flat: bool = False) -> tuple[str, ...]:
    keys = [f"{group}.{key}" for group, key in _PIN_FIELDS]
    if flat and isinstance(value, dict) and value.keys() == set(keys):
        dimensions = tuple(value[key] for key in keys)
    elif not flat and isinstance(value, dict) and value.keys() == {
        "formspec", "wos", "trellis"
    } and all(
        isinstance(value[group], dict)
        and value[group].keys() == {key for name, key in _PIN_FIELDS if name == group}
        for group in value
    ):
        dimensions = tuple(value[group][key] for group, key in _PIN_FIELDS)
    else:
        raise ValueError("malformed case pin")
    if any(not isinstance(item, str) or not item.strip() for item in dimensions):
        raise ValueError("case pin dimensions must be non-empty strings")
    if dimensions[2] not in _PIN_PHASES:
        raise ValueError("trellis.envelopeVersion is outside the supported phase lineage")
    return dimensions


def _validate_case_pins(
    events: Iterable[tuple[str, bytes, Optional[bytes]]],
) -> list[WosFinding]:
    return _inspect_case_pins(events)[2]


def _inspect_case_pins(events, pin_enabled=False):
    findings = []
    first_hash = None
    active = None
    open_pin = None
    migrations = []
    unpinned_case_created = []
    for index, (event_type, event_hash, payload) in enumerate(events):
        if index == 0:
            first_hash = event_hash
        record = _event_pin_payload(event_type, payload)
        data = record.get("data") if isinstance(record, dict) else None
        inline = isinstance(record, dict) and "pin" in record
        nested = isinstance(data, dict) and "pin" in data
        if event_type == _MIGRATION_PIN_CHANGED:
            pin_enabled = True
            if index == 0:
                findings.append(_failure("pin_missing", event_hash, "first anchored case event requires a case pin"))
                continue
            try:
                if active is None:
                    raise ValueError("MigrationPinChanged requires a valid active case pin")
                if not isinstance(data, dict):
                    raise ValueError("payload is not a valid MigrationPinChanged record")
                if inline:
                    raise ValueError("a WOS provenance pin must be carried in data.pin")
                if nested and _pin_dimensions(data["pin"]) != active:
                    raise ValueError("migration event pin differs from active case pin")
                authority = data.get("authorityBasis")
                if (
                    not isinstance(authority, dict)
                    or authority.keys() != {"kind", "value"}
                    or authority["kind"] not in ("uri", "actorPolicyRef")
                    or any(not isinstance(item, str) or not item.strip() for item in (
                        data.get("authorizingActorId"), authority["value"], data.get("migrationRationale")
                    ))
                ):
                    raise ValueError("MigrationPinChanged requires actor, authority basis, and rationale")
                if _pin_dimensions(data.get("priorPinSet"), flat=True) != active:
                    raise ValueError("MigrationPinChanged priorPinSet does not match active case pin")
                next_pin = _pin_dimensions(data.get("newPinSet"), flat=True)
                if _PIN_PHASES.index(next_pin[2]) < _PIN_PHASES.index(active[2]):
                    raise ValueError("MigrationPinChanged cannot move to an earlier Trellis envelope phase")
                migrations.append((event_hash, next_pin))
                active = next_pin
            except ValueError as error:
                findings.append(_failure("pin_transition_invalid", event_hash, str(error)))
            continue

        if inline or nested:
            pin_enabled = True
            try:
                if inline and (event_type.startswith("wos.") or "data" in record):
                    raise ValueError("a WOS provenance pin must be carried in data.pin")
                pin = _pin_dimensions(record["pin"] if inline else data["pin"])
                if index == 0:
                    open_pin = active = pin
                elif active is not None and active != pin:
                    findings.append(_failure("pin_mutation_rejected", event_hash, "event pin differs from active case pin"))
            except ValueError as error:
                findings.append(_failure("pin_invalid", event_hash, str(error)))
        elif event_type == WOS_CASE_CREATED_EVENT_TYPE:
            unpinned_case_created.append(event_hash)

    if pin_enabled:
        findings.extend(
            _failure("pin_missing", event_hash, "case_created requires a readable case pin")
            for event_hash in unpinned_case_created
        )
        if open_pin is None and all(finding.event_hash != first_hash for finding in findings):
            findings.insert(0, _failure("pin_missing", first_hash, "first anchored case event requires a case pin"))
    return open_pin, migrations, findings


_SEMANTICS_DIR = Path(__file__).with_name("semantics")


def _pin_object(dimensions):
    pin = {}
    for (group, key), value in zip(_PIN_FIELDS, dimensions):
        pin.setdefault(group, {})[key] = value
    return pin


def _pin_export_material(open_pin, migrations):
    semantics = {}
    for definition, wos, phase, _ in (open_pin, *(pin for _, pin in migrations)):
        if wos not in ("1.0", "1.0.0") or phase != "phase-1":
            raise ValueError(f"no offline verification library for WOS {wos} and Trellis {phase}")
        for spec, version, library in (
            ("formspec", definition, "formspec-response-1.md"),
            ("wos", wos, "wos-workflow-1.md"),
            ("trellis", phase, "trellis-phase-1.md"),
        ):
            safe = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789._-"
            encoded = "".join(chr(byte) if byte in safe else f"%{byte:02X}"
                              for byte in version.encode("utf-8"))
            path = f"semantics/{spec}@{encoded}/replay.md"
            if path not in semantics:
                semantics[path] = (_SEMANTICS_DIR / library).read_bytes()
    return {
        "open_pin": _pin_object(open_pin),
        "migrations": [[event_hash, _pin_object(pin)] for event_hash, pin in migrations],
        "semantics": {path: core._sha256(blob) for path, blob in semantics.items()},
    }, semantics


def _validate_pin_export(archive, manifest, events):
    extensions = core._map_lookup_optional_extensions(manifest) or {}
    declared = core.CASE_PINS_EXPORT_EXTENSION in extensions
    open_pin, migrations, findings = _inspect_case_pins(events, pin_enabled=declared)
    if findings or open_pin is None:
        return findings
    try:
        expected, semantics = _pin_export_material(open_pin, migrations)
    except ValueError as error:
        return [_failure("pin_semantics_unsupported", None, str(error))]
    if not declared:
        return [_failure("pin_mirror_missing", None, "governed export requires a signed case pin mirror")]
    if extensions[core.CASE_PINS_EXPORT_EXTENSION] != expected:
        return [_failure("pin_mirror_mismatch", None, "signed case pins or semantics digests differ from ledger-derived values")]
    if any(archive.get(path) != blob for path, blob in semantics.items()):
        return [_failure("pin_semantics_member_mismatch", None, "inline historical semantics differ from the embedded library")]
    return []


def _validate_native_provenance(
    events: list[core.ParsedSign1], payload_blobs: dict[bytes, bytes]
) -> list[WosFinding]:
    """Mirror of Rust `validate_native_provenance`; reports omit original values."""
    findings: list[WosFinding] = []
    for event in events:
        details = _event_details(event)
        if details is None or details.event_type != native_provenance.EVENT_TYPE:
            continue
        payload = core._readable_payload_bytes(details, payload_blobs)
        if payload is None:
            kind, message = (
                "native_provenance_payload_unavailable",
                "generic native provenance payload is unavailable for offline validation",
            )
        else:
            try:
                native_provenance.parse_native_record(payload)
            except core.VerifyError:
                kind, message = (
                    "native_provenance_invalid",
                    "generic native provenance payload fails WOS-owned shape or kind validation",
                )
            else:
                continue
        findings.append(_failure(kind, details.canonical_event_hash, message))
    return findings


def _is_wos_identity_attestation_event_type(event_type: str) -> bool:
    return event_type == WOS_IDENTITY_ATTESTATION_EVENT_TYPE


def _is_wos_operator_uri(value: str) -> bool:
    return value.startswith(WOS_OPERATOR_URI_PREFIX)


def _validate_export(
    archive: dict[str, bytes],
    events: list[core.ParsedSign1],
    payload_blobs: dict[bytes, bytes],
    manifest_map: dict,
    generated_at: core.TrellisTimestamp,
    *,
    publication: bool = False,
) -> list[WosFinding]:
    findings: list[WosFinding] = []

    try:
        signature_catalog_digest = _parse_signature_export_extension(manifest_map)
    except core.VerifyError as exc:
        findings.append(
            _failure(
                "signature_catalog_invalid",
                None,
                f"signature export extension is invalid: {exc}",
            )
        )
        signature_catalog_digest = None
    try:
        intake_catalog_digest = _parse_intake_export_extension(manifest_map)
    except core.VerifyError as exc:
        findings.append(
            _failure(
                "intake_handoff_catalog_invalid",
                None,
                f"intake export extension is invalid: {exc}",
            )
        )
        intake_catalog_digest = None

    # Mirror of Rust: `event_by_hash` is built inside `validate_signature_catalog`
    # / `validate_intake_catalog` (`crates/trellis-verify-wos/src/catalog.rs:66`,
    # `:169`) and never elsewhere. `export_events_duplicate_canonical_hash` is a
    # catalog-validator finding kind — it MUST NOT surface from exports that
    # carry neither catalog extension. Calling the indexer unconditionally
    # caused a Python/Rust drift on exports like `export/009-signed-acts-manifest-only`
    # where Python emitted a duplicate-hash finding ahead of
    # `signed_acts_manifest_extension_invalid` while Rust did not. ADR 0004
    # (Rust is byte authority): align Python to Rust.
    event_by_hash: dict[bytes, core.EventDetails] = {}
    if signature_catalog_digest is not None or intake_catalog_digest is not None:
        event_by_hash, duplicate_failures = core._index_events_by_canonical_hash(events)
        for failure in duplicate_failures:
            findings.append(_failure(failure.kind, None, failure.location))

    if signature_catalog_digest is not None:
        findings.extend(
            _validate_signature_catalog(
                archive,
                payload_blobs,
                signature_catalog_digest,
                event_by_hash,
                [d for d in map(_event_details, events) if d is not None],
                publication=publication,
            )
        )
    if intake_catalog_digest is not None:
        findings.extend(
            _validate_intake_catalog(
                archive,
                payload_blobs,
                intake_catalog_digest,
                event_by_hash,
                publication=publication,
            )
        )
    findings.extend(_validate_open_clock_export(archive, manifest_map, generated_at))
    findings.extend(_validate_signed_acts_projection(archive, events, payload_blobs, manifest_map))
    # 068 manifest extension: substrate-anchored proof of which signed-act
    # events landed. Mirror of Rust dispatch in `validate_export` at
    # `trellis/crates/trellis-verify-wos/src/lib.rs` (Task A7). Lives next to
    # the 066 projection validator above so the two extensions are validated
    # together; failures here are blocking (substrate-shape) while 066
    # render-drift is advisory.
    findings.extend(_validate_signed_acts_manifest_extension(archive, events, manifest_map))
    findings.extend(_validate_policy_closure(archive, events, manifest_map))
    findings.extend(_validate_pin_export(archive, manifest_map, _pin_event_rows(events, payload_blobs)))
    return findings


def _failure(kind: str, event_hash: Optional[bytes], detail: str) -> WosFinding:
    return WosFinding(kind, event_hash, "failure", detail)


def _advisory(kind: str, event_hash: Optional[bytes], detail: str) -> WosFinding:
    return WosFinding(kind, event_hash, "advisory", detail)


def _event_details(event: core.ParsedSign1) -> Optional[core.EventDetails]:
    try:
        return core._decode_event_details(event)
    except core.VerifyError:
        return None


def _validate_rescission_terminality(events: list[core.ParsedSign1]) -> list[WosFinding]:
    findings: list[WosFinding] = []
    rescission_terminal = False
    for event in events:
        details = _event_details(event)
        if details is None:
            continue
        if details.event_type == WOS_GOVERNANCE_DETERMINATION_RESCINDED_EVENT_TYPE:
            rescission_terminal = True
        elif details.event_type == WOS_GOVERNANCE_REINSTATED_EVENT_TYPE:
            rescission_terminal = False
        elif rescission_terminal and details.event_type.startswith(
            WOS_GOVERNANCE_DETERMINATION_PREFIX
        ):
            findings.append(
                _failure(
                    "rescission_terminality_violation",
                    details.canonical_event_hash,
                    "determination event follows rescission without reinstatement",
                )
            )
    return findings


def _parse_signature_export_extension(manifest_map: dict) -> Optional[bytes]:
    exts = core._map_lookup_optional_extensions(manifest_map)
    if exts is None:
        return None
    ext = exts.get(SIGNATURE_EXPORT_EXTENSION)
    if ext is None:
        return None
    if not isinstance(ext, dict):
        raise core.VerifyError("signature export extension is not a map")
    return core._map_lookup_fixed_bytes(ext, "signature_catalog_digest", 32)


def _parse_intake_export_extension(manifest_map: dict) -> Optional[bytes]:
    exts = core._map_lookup_optional_extensions(manifest_map)
    if exts is None:
        return None
    ext = exts.get(INTAKE_EXPORT_EXTENSION)
    if ext is None:
        return None
    if not isinstance(ext, dict):
        raise core.VerifyError("intake export extension is not a map")
    return core._map_lookup_fixed_bytes(ext, "intake_catalog_digest", 32)


def _parse_signed_acts_export_extension(manifest_map: dict) -> Optional[dict[str, Any]]:
    exts = core._map_lookup_optional_extensions(manifest_map)
    if exts is None:
        return None
    ext = exts.get(SIGNED_ACTS_EXPORT_EXTENSION)
    if ext is None:
        return None
    if not isinstance(ext, dict):
        raise core.VerifyError("signed acts export extension is not a map")
    catalog_ref = core._map_lookup_str(ext, "catalog_ref")
    derivation_rule = core._map_lookup_str(ext, "derivation_rule")
    if not isinstance(catalog_ref, str):
        raise core.VerifyError("signed acts catalog_ref is not text")
    if not isinstance(derivation_rule, str):
        raise core.VerifyError("signed acts derivation_rule is not text")
    return {
        "catalog_ref": catalog_ref,
        "catalog_digest": core._map_lookup_fixed_bytes(ext, "catalog_digest", 32),
        "derivation_rule": derivation_rule,
    }


def _parse_signed_acts_manifest_export_extension(
    manifest_map: dict,
) -> Optional[dict[str, Any]]:
    """Parse the `trellis.export.signed-acts.manifest.v1` manifest extension.

    Mirror of Rust `parse_signed_acts_manifest_extension` at
    `trellis/crates/trellis-verify-wos/src/signed_acts.rs` — extension
    shape is `{catalog_ref: tstr, manifest_digest: bstr(32), derivation_rule: tstr}`.
    Returns `None` when the extension is absent. Raises `core.VerifyError`
    when the extension is present but malformed.

    Field-evaluation order matches Rust:
    ``catalog_ref → manifest_digest → derivation_rule``. Task 2.e
    load-bearing decision — detail-text drift past verdict-kind
    agreement counts as a parity regression because callers (CLI,
    diagnostic surfaces) consume the first-fire field name as part of
    the verifier output shape.
    """
    exts = core._map_lookup_optional_extensions(manifest_map)
    if exts is None:
        return None
    ext = exts.get(SIGNED_ACTS_MANIFEST_EXPORT_EXTENSION)
    if ext is None:
        return None
    if not isinstance(ext, dict):
        raise core.VerifyError("signed acts manifest extension is not a map")
    catalog_ref = core._map_lookup_str(ext, "catalog_ref")
    if not isinstance(catalog_ref, str):
        raise core.VerifyError("signed acts manifest catalog_ref is not text")
    manifest_digest = core._map_lookup_fixed_bytes(ext, "manifest_digest", 32)
    derivation_rule = core._map_lookup_str(ext, "derivation_rule")
    if not isinstance(derivation_rule, str):
        raise core.VerifyError("signed acts manifest derivation_rule is not text")
    return {
        "catalog_ref": catalog_ref,
        "manifest_digest": manifest_digest,
        "derivation_rule": derivation_rule,
    }


def _parse_policy_closure_export_extension(manifest_map: dict) -> Optional[dict[str, Any]]:
    exts = core._map_lookup_optional_extensions(manifest_map)
    if exts is None:
        return None
    ext = exts.get(POLICY_CLOSURE_EXPORT_EXTENSION)
    if ext is None:
        return None
    if not isinstance(ext, dict):
        raise core.VerifyError("policy closure export extension is not a map")
    closure_ref = core._map_lookup_str(ext, "closure_ref")
    closure_version = core._map_lookup_str(ext, "closure_version")
    if not isinstance(closure_ref, str):
        raise core.VerifyError("policy closure closure_ref is not text")
    if not isinstance(closure_version, str):
        raise core.VerifyError("policy closure closure_version is not text")
    return {
        "closure_ref": closure_ref,
        "closure_digest": core._map_lookup_fixed_bytes(ext, "closure_digest", 32),
        "closure_version": closure_version,
    }


def _validate_policy_closure(
    archive: dict[str, bytes],
    events: list[core.ParsedSign1],
    manifest_map: dict,
) -> list[WosFinding]:
    has_member = POLICY_CLOSURE_MEMBER in archive
    try:
        extension = _parse_policy_closure_export_extension(manifest_map)
    except core.VerifyError as exc:
        return [
            _failure(
                "policy_closure_invalid",
                None,
                f"policy closure export extension is invalid: {exc}",
            )
        ]
    if extension is None and not has_member:
        return _missing_policy_closure_for_signed_scope(archive, events)
    if extension is None:
        return [
            _failure(
                "policy_closure_unbound",
                None,
                "067-policy-closure.cbor is present without trellis.export.policy-closure.v1",
            )
        ]
    if not has_member:
        return [
            _failure(
                "missing_policy_closure",
                None,
                "export is missing 067-policy-closure.cbor",
            )
        ]

    findings: list[WosFinding] = []
    closure_bytes = archive[POLICY_CLOSURE_MEMBER]
    if extension["closure_ref"] != POLICY_CLOSURE_MEMBER:
        findings.append(
            _failure(
                "policy_closure_invalid",
                None,
                f"policy closure_ref must be {POLICY_CLOSURE_MEMBER}, got {extension['closure_ref']}",
            )
        )
    if core._sha256(closure_bytes) != extension["closure_digest"]:
        findings.append(
            _failure(
                "policy_closure_digest_mismatch",
                None,
                "policy closure digest does not match manifest extension",
            )
        )
    try:
        _validate_policy_closure_member(closure_bytes, extension["closure_version"])
    except Exception as exc:  # noqa: BLE001
        findings.append(
            _failure(
                "policy_closure_invalid",
                None,
                f"067-policy-closure.cbor is invalid: {exc}",
            )
        )
    return findings


def _validate_policy_closure_member(
    closure_bytes: bytes, expected_version: str
) -> None:
    # Layer 1: parse-side dup-key rejection at every nesting depth, BEFORE
    # cbor2.loads (which would silently coalesce duplicate map keys).
    try:
        reject_duplicate_canonical_map_keys(closure_bytes)
    except CborStrictError as exc:
        raise core.VerifyError(str(exc)) from exc

    # Layer 2: decode then canonical re-encode under §4.2.2. We rebuild via
    # our own encoder rather than `cbor2.dumps(..., canonical=True)` because
    # cbor2 implements §4.2.1 (length-first), not §4.2.2 (bytewise on
    # encoded-key bytes) — see trellis/specs/canonical-cbor-profile.md.
    closure = cbor2.loads(closure_bytes)
    try:
        reencoded = encode_canonical_cbor_value(closure)
    except CanonicalCborError as exc:
        raise core.VerifyError(
            f"policy closure member is not canonical CBOR: {exc}"
        ) from exc
    if reencoded != closure_bytes:
        raise core.VerifyError("policy closure member is not canonical CBOR")
    if not isinstance(closure, dict):
        raise core.VerifyError("policy closure is not a map")
    schema_version = core._map_lookup_u64(closure, "closure_schema_version")
    if schema_version != POLICY_CLOSURE_SCHEMA_VERSION:
        raise core.VerifyError(
            f"closure_schema_version must be {POLICY_CLOSURE_SCHEMA_VERSION}, got {schema_version}"
        )
    closure_version = core._map_lookup_str(closure, "closure_version")
    if closure_version != expected_version:
        raise core.VerifyError(
            f"closure_version {closure_version} does not match manifest extension {expected_version}"
        )
    verifier_boundary = core._map_lookup_map(closure, "verifier_boundary")
    _require_bool(verifier_boundary, "bundle_admission_policy_evidence", True)
    _require_bool(verifier_boundary, "bundle_trust_roots_authoritative", False)
    _require_bool(verifier_boundary, "verifier_supplied_trust_roots_required", True)
    _require_bool(
        verifier_boundary, "verifier_supplied_adapter_allowlists_required", True
    )
    _require_bool(verifier_boundary, "server_operational_config_included", False)

    artifacts = core._map_lookup_array(closure, "artifacts")
    if not artifacts:
        raise core.VerifyError("artifacts must not be empty")
    seen: set[str] = set()
    for index, artifact in enumerate(artifacts):
        if not isinstance(artifact, dict):
            raise core.VerifyError(f"artifacts[{index}] is not a map")
        kind = _validate_policy_closure_artifact(artifact, index)
        seen.add(kind)
    missing = sorted(REQUIRED_POLICY_CLOSURE_ARTIFACT_KINDS - seen)
    if missing:
        raise core.VerifyError(f"artifacts missing required kind {missing[0]}")


def _validate_policy_closure_artifact(artifact: dict, index: int) -> str:
    for field in ("owner", "kind", "version", "ref", "valid_from"):
        value = core._map_lookup_str(artifact, field)
        if value.strip() == "":
            raise core.VerifyError(f"artifacts[{index}].{field} must not be empty")
    algorithm = core._map_lookup_str(artifact, "digest_algorithm")
    if algorithm != "sha-256":
        raise core.VerifyError(f"artifacts[{index}].digest_algorithm must be sha-256")
    core._map_lookup_fixed_bytes(artifact, "digest", 32)
    valid_to = artifact.get("valid_to")
    if valid_to is not None and not isinstance(valid_to, str):
        raise core.VerifyError(f"artifacts[{index}].valid_to must be text or null")
    return core._map_lookup_str(artifact, "kind")


def _missing_policy_closure_for_signed_scope(
    archive: dict[str, bytes], events: list[core.ParsedSign1]
) -> list[WosFinding]:
    if "000-manifest.cbor" in archive and _contains_signature_affirmation(events):
        return [
            _advisory(
                "policy_closure_missing_for_signed_scope",
                None,
                "export contains signature affirmation events but no policy closure evidence",
            )
        ]
    return []


def _contains_signature_affirmation(events: list[core.ParsedSign1]) -> bool:
    for event in events:
        details = _event_details(event)
        if (
            details is not None
            and details.event_type == WOS_SIGNATURE_AFFIRMATION_EVENT_TYPE
        ):
            return True
    return False


def _require_bool(m: dict, key: str, expected: bool) -> None:
    actual = core._map_lookup_bool(m, key)
    if actual != expected:
        raise core.VerifyError(f"{key} must be {expected}")


def derive_signed_acts_manifest_v1(
    events: Iterable[core.EventDetails],
) -> list[tuple[bytes, str]]:
    """Walk `events` and return a sorted list of
    `(canonical_event_hash, event_type)` tuples — one per input event.

    Mirror of Rust `derive_signed_acts_manifest_v1` at
    `trellis/crates/trellis-verify-wos/src/signed_acts.rs`. Sorted by
    `(hash bytes ASC, event_type ASC)` — Python tuple ordering on
    `(bytes, str)` matches `entries.sort()` in Rust byte-for-byte.

    Callers are responsible for pre-selecting candidate events (e.g.
    filtering by event_type against the WOS signed-acts allowlist).
    The in-tree caller `_validate_signed_acts_manifest_extension`
    pre-filters before invoking this deriver.

    Output is the input to :func:`encode_signed_acts_manifest_v1`,
    which produces the byte form of `068-signed-acts-manifest.cbor`
    (Task A1).

    Raises (Task 2.c — closed rejection set; error STRINGS are
    byte-identical to Rust so the verifier output shape stays
    cross-runtime-aligned):

    - ``core.VerifyError`` with detail
      ``signed-acts manifest entry has empty canonical_event_hash
      for event_type {event_type}`` — when an input event has an
      empty ``canonical_event_hash``. Python-specific because
      ``EventDetails.canonical_event_hash`` is ``bytes`` (the empty
      byte string is representable); Rust's
      ``DomainEvent.canonical_event_hash`` is ``[u8; 32]`` so the
      type system enforces non-emptiness ahead of runtime.
    - ``core.VerifyError`` with detail
      ``signed-acts manifest entry event_type {event_type} is not
      in the closed WOS allowlist ({affirmation}, {admission_failed})``
      — when an input event's ``event_type`` is not in the closed
      WOS signed-acts allowlist. Per Core §6.7 + the
      ``signed-acts.manifest.v1`` extension contract, the manifest
      may only project events from this allowlist; anything else
      is a derivation-input bug at the caller.
    - ``core.VerifyError`` with detail
      ``signed-acts manifest has duplicate (canonical_event_hash,
      event_type) tuple for event_type {event_type}`` — when two
      input events produce identical ``(hash, event_type)`` tuples.
      Surfaces earlier than the canonical-CBOR encoder's post-sort
      duplicate-key check so callers see the precise input that
      triggered it.
    """

    entries: list[tuple[bytes, str]] = []
    for details in events:
        if not details.canonical_event_hash:
            raise core.VerifyError(
                f"signed-acts manifest entry has empty canonical_event_hash "
                f"for event_type {details.event_type}"
            )
        if details.event_type not in (
            WOS_SIGNATURE_AFFIRMATION_EVENT_TYPE,
            WOS_SIGNATURE_ADMISSION_FAILED_EVENT_TYPE,
        ):
            raise core.VerifyError(
                f"signed-acts manifest entry event_type {details.event_type} "
                f"is not in the closed WOS allowlist "
                f"({WOS_SIGNATURE_AFFIRMATION_EVENT_TYPE}, "
                f"{WOS_SIGNATURE_ADMISSION_FAILED_EVENT_TYPE})"
            )
        entries.append((details.canonical_event_hash, details.event_type))
    entries.sort()
    # Single linear pass on the sorted entries — duplicates land adjacent.
    for idx in range(1, len(entries)):
        if entries[idx] == entries[idx - 1]:
            raise core.VerifyError(
                f"signed-acts manifest has duplicate (canonical_event_hash, "
                f"event_type) tuple for event_type {entries[idx][1]}"
            )
    return entries


def encode_signed_acts_manifest_v1(manifest: list[tuple[bytes, str]]) -> bytes:
    """Canonical-CBOR encode a signed-acts manifest under §4.2.2.

    Layout: a CBOR array with one element per tuple, each element a 2-element
    CBOR array `[bstr(hash), tstr(event_type)]`. Routes through
    :func:`encode_canonical_cbor_value` so the output matches the Trellis §4.2.2
    canonical CBOR profile and is byte-identical to Rust
    `encode_signed_acts_manifest_v1` at
    `trellis/crates/trellis-verify-wos/src/signed_acts.rs:270` (ADR 0004 —
    Rust is byte authority).

    This MUST NOT use `cbor2.dumps(..., canonical=True)`: cbor2 implements
    §4.2.1 (length-first sort) rather than §4.2.2 (bytewise sort on encoded
    key bytes). For a homogeneous bstr/tstr 2-tuple pair the wire bytes happen
    to coincide, but routing through the canonical encoder keeps the call site
    aligned with the profile in case future layouts add map nesting.
    """

    canonical_pairs: list[list[Any]] = [
        [event_hash, event_type] for event_hash, event_type in manifest
    ]
    return encode_canonical_cbor_value(canonical_pairs)


def _validate_signed_acts_manifest_extension(
    archive: dict[str, bytes],
    events: list[core.ParsedSign1],
    manifest_map: dict,
) -> list[WosFinding]:
    """Validate the substrate-anchored `068-signed-acts-manifest.cbor` member
    against its `trellis.export.signed-acts.manifest.v1` extension binding and
    re-derived manifest bytes.

    Mirror of Rust `validate_signed_acts_manifest_extension` at
    `trellis/crates/trellis-verify-wos/src/signed_acts.rs:82-185` (Task A7).
    All five finding kinds emitted here are `Severity::Failure` and surface
    under `projection_integrity` per `_is_projection_finding`.

    Four-way present/absent dispatch on `(extension, member)`:
      - (absent, absent) → OK (no manifest claimed)
      - (absent, present) → `signed_acts_manifest_member_unbound`
      - (present, absent) → `signed_acts_manifest_missing_member`
      - (present, present) → bound validation:
          - shape/parse errors → `signed_acts_manifest_extension_invalid`
          - SHA-256(member) != extension.manifest_digest
            → `signed_acts_manifest_extension_digest_mismatch`
          - re-derived bytes != member bytes → `signed_acts_manifest_mismatch`
    """
    has_member = SIGNED_ACTS_MANIFEST_MEMBER in archive
    try:
        extension = _parse_signed_acts_manifest_export_extension(manifest_map)
    except core.VerifyError as exc:
        return [
            _failure(
                "signed_acts_manifest_extension_invalid",
                None,
                f"signed acts manifest extension is invalid: {exc}",
            )
        ]
    if extension is None and not has_member:
        return []
    if extension is None:
        return [
            _failure(
                "signed_acts_manifest_member_unbound",
                None,
                f"{SIGNED_ACTS_MANIFEST_MEMBER} is present without "
                f"{SIGNED_ACTS_MANIFEST_EXPORT_EXTENSION}",
            )
        ]
    if not has_member:
        return [
            _failure(
                "signed_acts_manifest_missing_member",
                None,
                f"{SIGNED_ACTS_MANIFEST_EXPORT_EXTENSION} is declared but "
                f"{SIGNED_ACTS_MANIFEST_MEMBER} is missing from the export",
            )
        ]

    findings: list[WosFinding] = []
    member_bytes = archive[SIGNED_ACTS_MANIFEST_MEMBER]
    if extension["catalog_ref"] != SIGNED_ACTS_MANIFEST_MEMBER:
        findings.append(
            _failure(
                "signed_acts_manifest_extension_invalid",
                None,
                f"signed acts manifest catalog_ref must be "
                f"{SIGNED_ACTS_MANIFEST_MEMBER}, got {extension['catalog_ref']}",
            )
        )
    if extension["derivation_rule"] != SIGNED_ACTS_MANIFEST_DERIVATION_RULE_V1:
        findings.append(
            _failure(
                "signed_acts_manifest_extension_invalid",
                None,
                f"signed acts manifest derivation_rule must be "
                f"{SIGNED_ACTS_MANIFEST_DERIVATION_RULE_V1}, got "
                f"{extension['derivation_rule']}",
            )
        )
    if core._sha256(member_bytes) != extension["manifest_digest"]:
        findings.append(
            _failure(
                "signed_acts_manifest_extension_digest_mismatch",
                None,
                "signed acts manifest digest does not match manifest extension",
            )
        )
        # Mirror Rust early-return: if the digest binding is broken, the
        # re-derivation comparison cannot meaningfully attribute blame —
        # surface the digest mismatch alone.
        return findings

    # Re-derive the manifest from sealed source events. `derive_signed_acts_manifest_v1`
    # consumes `EventDetails`; decode each ParsedSign1 once, skipping any whose
    # envelope cannot be parsed (those surface via core substrate findings).
    # Task 2.c — the deriver is now strict on event_type; pre-filter so the
    # substrate's mixed-event-type input stays the call site's responsibility,
    # mirroring the Rust call site at `validate_bound_signed_acts_manifest_extension`.
    decoded_events: list[core.EventDetails] = []
    for event in events:
        details = _event_details(event)
        if details is not None and details.event_type in (
            WOS_SIGNATURE_AFFIRMATION_EVENT_TYPE,
            WOS_SIGNATURE_ADMISSION_FAILED_EVENT_TYPE,
        ):
            decoded_events.append(details)
    # F2: split try/except so derive failures and encode failures carry
    # distinct prefixes, byte-identical to Rust (`signed_acts.rs:167-188`).
    # Encode-branch is structurally inert per Wave 4 (Task 2.d docstring
    # honesty) — `encode_signed_acts_manifest_v1` cannot fail for the
    # current manifest input shape — but the split closes a dormant
    # divergence the published-shape contract covers exhaustively.
    try:
        manifest = derive_signed_acts_manifest_v1(decoded_events)
    except core.VerifyError as exc:
        findings.append(
            _failure(
                "signed_acts_manifest_extension_invalid",
                None,
                f"signed acts manifest derivation failed: {exc}",
            )
        )
        return findings
    try:
        derived = encode_signed_acts_manifest_v1(manifest)
    except CanonicalCborError as exc:
        findings.append(
            _failure(
                "signed_acts_manifest_extension_invalid",
                None,
                f"signed acts manifest encoding failed: {exc}",
            )
        )
        return findings

    if derived != member_bytes:
        findings.append(
            _failure(
                "signed_acts_manifest_mismatch",
                None,
                f"{SIGNED_ACTS_MANIFEST_MEMBER} bytes do not match deterministic "
                f"signed-acts-manifest-v1 derivation",
            )
        )
    return findings


def _validate_signed_acts_projection(
    archive: dict[str, bytes],
    events: list[core.ParsedSign1],
    payload_blobs: dict[bytes, bytes],
    manifest_map: dict,
) -> list[WosFinding]:
    has_member = SIGNED_ACTS_MEMBER in archive
    try:
        extension = _parse_signed_acts_export_extension(manifest_map)
    except core.VerifyError as exc:
        return [
            _failure(
                "signed_acts_catalog_invalid",
                None,
                f"signed acts export extension is invalid: {exc}",
            )
        ]
    if extension is None and not has_member:
        return []
    if extension is None:
        return [
            _failure(
                "signed_acts_catalog_unbound",
                None,
                "066-signed-acts.cbor is present without trellis.export.signed-acts.v1",
            )
        ]
    if not has_member:
        return [
            _failure(
                "missing_signed_acts_catalog",
                None,
                "export is missing 066-signed-acts.cbor",
            )
        ]

    findings: list[WosFinding] = []
    catalog_bytes = archive[SIGNED_ACTS_MEMBER]
    if extension["catalog_ref"] != SIGNED_ACTS_MEMBER:
        findings.append(
            _failure(
                "signed_acts_catalog_invalid",
                None,
                f"signed acts catalog_ref must be {SIGNED_ACTS_MEMBER}, got {extension['catalog_ref']}",
            )
        )
    if core._sha256(catalog_bytes) != extension["catalog_digest"]:
        findings.append(
            _failure(
                "signed_acts_catalog_digest_mismatch",
                None,
                "signed acts catalog digest does not match manifest extension",
            )
        )
    try:
        catalog_value = cbor2.loads(catalog_bytes)
    except Exception as exc:
        findings.append(
            _failure(
                "signed_acts_catalog_invalid",
                None,
                f"066-signed-acts.cbor is invalid CBOR: {exc}",
            )
        )
        return findings
    if extension["derivation_rule"] not in _signed_acts_derivation_rules():
        supported = ", ".join(sorted(_signed_acts_derivation_rules()))
        findings.append(
            _failure(
                "signed_acts_catalog_invalid",
                None,
                f"unsupported signed acts derivation_rule {extension['derivation_rule']}; supported rules: {supported}",
            )
        )
        return findings
    try:
        _validate_signed_acts_catalog_root(catalog_value, extension["derivation_rule"])
    except core.VerifyError as exc:
        findings.append(
            _failure(
                "signed_acts_catalog_invalid",
                None,
                f"066-signed-acts.cbor is invalid: {exc}",
            )
        )
        return findings
    try:
        derived = _derive_signed_acts_catalog(
            extension["derivation_rule"], events, payload_blobs
        )
    except core.VerifyError as exc:
        findings.append(_failure("signed_acts_catalog_invalid", None, str(exc)))
        return findings
    if derived != catalog_bytes:
        # Render drift is advisory: the 068 manifest member is the substrate-anchored
        # proof of which events landed; the 066 catalog is a downstream projection
        # whose bytes can legitimately drift across renderers. Substrate-shape
        # failures (catalog missing, digest mismatched, catalog unbound, CBOR
        # invalid) remain `failure` above. Mirrors Rust `validate_bound_signed_acts_projection`
        # at `crates/trellis-verify-wos/src/signed_acts.rs` (Task A7).
        findings.append(
            _advisory(
                "signed_acts_render_drift",
                None,
                "signed acts catalog does not match deterministic WOS/Formspec derivation",
            )
        )
    return findings


def _validate_signed_acts_catalog_root(value: Any, derivation_rule: str) -> None:
    if not isinstance(value, dict):
        raise core.VerifyError("signed acts catalog root is not a map")
    if value.get("projection_schema_version") != 1:
        raise core.VerifyError("projection_schema_version must be 1")
    if value.get("derivation_rule_id") != derivation_rule:
        raise core.VerifyError(
            f"derivation_rule_id must match manifest derivation_rule {derivation_rule}"
        )
    if not isinstance(value.get("acts"), list):
        raise core.VerifyError("acts must be an array")


def _derive_signed_acts_catalog(
    derivation_rule: str,
    events: list[core.ParsedSign1], payload_blobs: dict[bytes, bytes]
) -> bytes:
    derive = _signed_acts_derivation_rules().get(derivation_rule)
    if derive is None:
        supported = ", ".join(sorted(_signed_acts_derivation_rules()))
        raise core.VerifyError(
            f"unsupported signed acts derivation_rule {derivation_rule}; supported rules: {supported}"
        )
    return derive(events, payload_blobs)


def _signed_acts_derivation_rules() -> dict[
    str, Callable[[list[core.ParsedSign1], dict[bytes, bytes]], bytes]
]:
    return {
        SIGNED_ACTS_DERIVATION_RULE_V1: _derive_signed_acts_catalog_v1,
        SIGNED_ACTS_DERIVATION_RULE_V2: _derive_signed_acts_catalog_v2,
    }


def _derive_signed_acts_catalog_v1(
    events: list[core.ParsedSign1], payload_blobs: dict[bytes, bytes]
) -> bytes:
    return _derive_signed_acts_catalog_for_rule(
        events, payload_blobs, SIGNED_ACTS_DERIVATION_RULE_V1, False
    )


def _derive_signed_acts_catalog_v2(
    events: list[core.ParsedSign1], payload_blobs: dict[bytes, bytes]
) -> bytes:
    return _derive_signed_acts_catalog_for_rule(
        events, payload_blobs, SIGNED_ACTS_DERIVATION_RULE_V2, True
    )


def _derive_signed_acts_catalog_for_rule(
    events: list[core.ParsedSign1],
    payload_blobs: dict[bytes, bytes],
    derivation_rule: str,
    fallback_act_id_allowed: bool,
) -> bytes:
    acts: list[dict[str, Any]] = []
    for event in events:
        details = _event_details(event)
        if details is None:
            continue
        if details.event_type == WOS_SIGNATURE_AFFIRMATION_EVENT_TYPE:
            payload = core._readable_payload_bytes(details, payload_blobs)
            if payload is None:
                raise core.VerifyError(
                    f"signature affirmation payload unreadable for {details.canonical_event_hash.hex()}"
                )
            record = _parse_signature_affirmation_record(
                payload, WOS_SIGNATURE_AFFIRMATION_EVENT_TYPE
            )
            acts.append(
                _project_admitted_act(details, record, fallback_act_id_allowed)
            )
        elif details.event_type == WOS_SIGNATURE_ADMISSION_FAILED_EVENT_TYPE:
            payload = core._readable_payload_bytes(details, payload_blobs)
            if payload is None:
                raise core.VerifyError(
                    f"signature admission-failed payload unreadable for {details.canonical_event_hash.hex()}"
                )
            record = _parse_signature_admission_failed_record(
                payload, WOS_SIGNATURE_ADMISSION_FAILED_EVENT_TYPE
            )
            acts.append(_project_rejected_act(details, record))

    acts = _correlate_projected_acts(acts)
    acts.sort(
        key=lambda act: (
            str(act["act_id"]),
            str(act["signed_at"]),
            cbor2.dumps(act["source_refs"][0], canonical=True),
        )
    )
    return cbor2.dumps(
        {
            "projection_schema_version": 1,
            "derivation_rule_id": derivation_rule,
            "acts": acts,
        },
        canonical=True,
    )


def _correlate_projected_acts(acts: list[dict[str, Any]]) -> list[dict[str, Any]]:
    correlated: dict[str, tuple[bytes, dict[bytes, dict[str, Any]], dict[str, Any]]] = {}
    seen_source_refs: set[bytes] = set()
    for act in acts:
        act_id = str(act["act_id"])
        compatibility_key = cbor2.dumps(
            {key: value for key, value in act.items() if key != "source_refs"},
            canonical=True,
        )
        source_refs = act.get("source_refs")
        if not isinstance(source_refs, list) or not source_refs:
            raise core.VerifyError("projected act source_refs missing")
        if act_id in correlated:
            existing_key, existing_refs, existing_act = correlated[act_id]
            if existing_key != compatibility_key:
                raise core.VerifyError(
                    f"act_correlation_conflict: act_id `{act_id}` has incompatible projection fields"
                )
        else:
            existing_refs = {}
            existing_act = dict(act)
            correlated[act_id] = (compatibility_key, existing_refs, existing_act)
        for source_ref in source_refs:
            duplicate_key = cbor2.dumps(source_ref, canonical=True)
            if duplicate_key in seen_source_refs:
                raise core.VerifyError("signed acts projection repeats a source_ref")
            seen_source_refs.add(duplicate_key)
            source_ref_key = _source_ref_sort_key(source_ref)
            if source_ref_key in existing_refs:
                raise core.VerifyError("signed acts projection repeats a source_ref")
            existing_refs[source_ref_key] = source_ref

    merged: list[dict[str, Any]] = []
    for _compatibility_key, source_refs, act in correlated.values():
        act["source_refs"] = [source_refs[key] for key in sorted(source_refs)]
        merged.append(act)
    return merged


def _project_admitted_act(
    details: core.EventDetails,
    record: dict[str, Any],
    fallback_act_id_allowed: bool,
) -> dict[str, Any]:
    intent = record.get("signing_intent")
    if not isinstance(intent, str):
        raise core.VerifyError("signature affirmation missing signingIntent")
    source_refs = _sorted_source_refs(
        [_source_ref(details, "signature-affirmation")]
    )
    act_id = _projected_act_id(
        record.get("signing_act_id"), source_refs, fallback_act_id_allowed
    )
    return {
        "act_id": act_id,
        "signer": {
            "id": record["signer_id"],
            "role": record["role"],
            "role_ref": record["role_id"],
            "identity_evidence_refs": [],
        },
        "bound": {
            "subject_kind": "formspec-response",
            "subject_hash": record.get("signed_payload_digest"),
            "subject_hash_algorithm": record.get("signed_payload_digest_algorithm"),
            "presentation_hash": record["presentation_hash"],
            "document_id": record["document_id"],
            "document_ref": record.get("document_ref"),
            "content_hash": record["document_hash"],
            "content_hash_algorithm": record["document_hash_algorithm"],
        },
        "intent": intent,
        "consent": record["consent_reference"],
        "admission": {
            "outcome": "admitted",
            "source_response_ref": record["source_response_ref"],
            "source_signature_system": record.get("source_signature_system"),
            "source_signature_id": record.get("source_signature_id"),
            "signature_provider": record["signature_provider"],
            "ceremony_id": record["ceremony_id"],
            "profile_ref": record.get("profile_ref"),
            "profile_key": record.get("profile_key"),
            "signed_payload_digest": record.get("signed_payload_digest"),
            "signed_payload_digest_algorithm": record.get(
                "signed_payload_digest_algorithm"
            ),
            "primitive_verification": record.get("primitive_verification"),
            "failure_reason": None,
        },
        "witness_of": record.get("witnessed_signature_ref"),
        "signed_at": record["signed_at"],
        "source_refs": source_refs,
    }


def _project_rejected_act(
    details: core.EventDetails, record: dict[str, Any]
) -> dict[str, Any]:
    return {
        "act_id": record["signature_id"],
        "signer": {
            "id": record.get("signer_id"),
            "role": None,
            "role_ref": None,
            "identity_evidence_refs": [],
        },
        "bound": {
            "subject_kind": "formspec-response",
            "subject_hash": record["signed_payload_digest"],
            "subject_hash_algorithm": None,
            "presentation_hash": None,
            "document_id": None,
            "document_ref": None,
            "content_hash": record["signed_payload_digest"],
            "content_hash_algorithm": None,
        },
        "intent": record["signing_intent"],
        "consent": None,
        "admission": {
            "outcome": "rejected",
            "source_response_ref": record["response_id"],
            "source_signature_system": None,
            "source_signature_id": record["signature_id"],
            "signature_provider": None,
            "ceremony_id": None,
            "profile_ref": None,
            "profile_key": None,
            "signed_payload_digest": record["signed_payload_digest"],
            "signed_payload_digest_algorithm": None,
            "primitive_verification": None,
            "failure_reason": record["reason"],
        },
        "witness_of": None,
        "signed_at": record["emitted_at"],
        "source_refs": _sorted_source_refs(
            [_source_ref(details, "signature-admission-failed")]
        ),
    }


def _source_ref(details: core.EventDetails, kind: str) -> dict[str, Any]:
    return {
        "layer": "wos",
        "kind": kind,
        "ref": details.canonical_event_hash,
    }


def _projected_act_id(
    signing_act_id: object,
    source_refs: list[dict[str, Any]],
    fallback_act_id_allowed: bool,
) -> str:
    if isinstance(signing_act_id, str):
        return signing_act_id
    if signing_act_id is not None:
        raise core.VerifyError("signingActId must be text")
    if not fallback_act_id_allowed:
        raise core.VerifyError("signature affirmation missing signingActId")
    # Route the fallback act_id preimage through the §4.2.2 canonical encoder
    # so the Python output matches the Rust authority byte-for-byte.
    # `cbor2.dumps(..., canonical=True)` is §4.2.1 (length-first key sort)
    # and would silently diverge from Rust's `encode_canonical_cbor_value`
    # the moment a `source_refs` schema exercises a §4.2.1↔§4.2.2 disagreement
    # (e.g., mixed major-type keys or a nested map under `ref`). WOS-TV-019
    # pins this preimage to the §4.2.2 profile; honor it here.
    source_ref_bytes = encode_canonical_cbor_value(source_refs)
    digest = hashlib.sha256(source_ref_bytes).hexdigest()
    return f"{FALLBACK_ACT_ID_DERIVATION_RULE}:{digest}"


def _sorted_source_refs(source_refs: list[dict[str, Any]]) -> list[dict[str, Any]]:
    return sorted(
        source_refs,
        key=_source_ref_sort_key,
    )


def _source_ref_sort_key(ref: dict[str, Any]) -> tuple[str, str, bytes]:
    return (
        str(ref["layer"]),
        str(ref["kind"]),
        cbor2.dumps(ref["ref"], canonical=True),
    )


def _validate_signature_catalog(
    archive: dict[str, bytes],
    payload_blobs: dict[bytes, bytes],
    catalog_digest: bytes,
    event_by_hash: dict[bytes, core.EventDetails],
    ordered_events: list[core.EventDetails],
    *,
    publication: bool,
) -> list[WosFinding]:
    """Mirror of Rust `validate_signature_catalog_phase`.

    The publication phase defers protected content (legacy rows' protected
    Responses and Source task content); the strict phase demands it.
    """
    findings: list[WosFinding] = []
    cat_bytes = archive.get("062-signature-affirmations.cbor")
    if cat_bytes is None:
        return [
            _failure(
                "missing_signature_catalog",
                None,
                "export is missing 062-signature-affirmations.cbor",
            )
        ]
    if core._sha256(cat_bytes) != catalog_digest:
        findings.append(
            _failure(
                "signature_catalog_digest_mismatch",
                None,
                "signature catalog digest does not match manifest extension",
            )
        )
    try:
        entries, tasks = source_content.read_signature_catalog(cat_bytes)
    except core.VerifyError as exc:
        return [
            _failure(
                "signature_catalog_invalid",
                None,
                f"signature catalog is invalid: {exc}",
            )
        ]
    seen_row: set[bytes] = set()
    for row in entries:
        h = row["canonical_event_hash"]
        if h in seen_row:
            findings.append(
                _failure(
                    "signature_catalog_duplicate_event",
                    h,
                    "signature catalog repeats an event hash",
                )
            )
        seen_row.add(h)
    for row in entries:
        findings.extend(
            _validate_signature_entry(
                row, payload_blobs, event_by_hash, require_protected_content=not publication
            )
        )
    findings.extend(
        _source_task_findings(
            tasks, ordered_events, payload_blobs, require_content=not publication
        )
    )
    return findings


def _validate_signature_entry(
    row: dict[str, Any],
    payload_blobs: dict[bytes, bytes],
    event_by_hash: dict[bytes, core.EventDetails],
    *,
    require_protected_content: bool,
) -> list[WosFinding]:
    h = row["canonical_event_hash"]
    det = event_by_hash.get(h)
    if det is None:
        return [
            _failure(
                "signature_catalog_event_unresolved",
                h,
                "signature catalog references an event absent from the export",
            )
        ]
    if det.event_type != WOS_SIGNATURE_AFFIRMATION_EVENT_TYPE:
        return [
            _failure(
                "signature_catalog_event_type_mismatch",
                h,
                "signature catalog event is not a WOS signature affirmation",
            )
        ]
    payload = core._readable_payload_bytes(det, payload_blobs)
    if payload is None:
        return [
            _failure(
                "signature_affirmation_payload_unreadable",
                h,
                "signature affirmation payload is not readable",
            )
        ]
    try:
        record = _parse_signature_affirmation_record(
            payload, WOS_SIGNATURE_AFFIRMATION_EVENT_TYPE
        )
    except core.VerifyError as exc:
        return [
            _failure(
                "signature_affirmation_payload_invalid",
                h,
                f"signature affirmation payload is invalid: {exc}",
            )
        ]
    findings: list[WosFinding] = []
    if not core._signature_entry_matches_record(row, record):
        findings.append(
            _failure(
                "signature_catalog_mismatch",
                h,
                "signature catalog fields do not match the signed record",
            )
        )
    findings.extend(
        _protected_response_findings(
            row["protected_response"],
            h,
            "signature",
            row["source_response_ref"],
            require_protected_content,
        )
    )
    return findings


def _protected_response_findings(
    locator: Optional[dict[str, Any]],
    anchor: bytes,
    anchor_label: str,
    response_ref: str,
    require_protected_content: bool,
    response_hash: Optional[str] = None,
) -> list[WosFinding]:
    """Codec binding cannot confer decryption or Source signature authority."""
    if locator is None:
        return []
    findings: list[WosFinding] = []
    if (
        locator["native_event_hash"] != anchor
        or locator["response_ref"] != response_ref
        or (response_hash is not None and locator["response_hash"] != response_hash)
    ):
        findings.append(
            _failure(
                "protected_response_native_binding_mismatch",
                anchor,
                f"protected Response locator differs from the actual {anchor_label} anchor",
            )
        )
    if require_protected_content:
        findings.append(
            _failure(
                "protected_response_unavailable",
                anchor,
                "protected Response requires independently admitted opening and Source verification",
            )
        )
    return findings


def _source_task_findings(
    tasks: list[dict[str, Any]],
    ordered_events: list[core.EventDetails],
    payload_blobs: dict[bytes, bytes],
    *,
    require_content: bool,
) -> list[WosFinding]:
    """Mirror of Rust `source_signed_task::structural_findings`."""
    detail = "Source task content requires exact admitted native, policy and owning proof bindings"
    findings: list[WosFinding] = []
    anchors: set[bytes] = set()
    index = source_content.native_task_index(ordered_events, payload_blobs) if tasks else None
    for task in tasks:
        h = task["canonical_event_hash"]
        if h in anchors:
            findings.append(_failure("source_task_catalog_duplicate", h, detail))
        anchors.add(h)
        if source_content.native_join_error(task, index) is not None:
            findings.append(_failure("source_task_native_join_mismatch", h, detail))
        if require_content:
            findings.append(_failure("source_task_content_unavailable", h, detail))
    return findings


def _validate_intake_catalog(
    archive: dict[str, bytes],
    payload_blobs: dict[bytes, bytes],
    catalog_digest: bytes,
    event_by_hash: dict[bytes, core.EventDetails],
    *,
    publication: bool,
) -> list[WosFinding]:
    findings: list[WosFinding] = []
    cat_bytes = archive.get("063-intake-handoffs.cbor")
    if cat_bytes is None:
        return [
            _failure(
                "missing_intake_handoff_catalog",
                None,
                "export is missing 063-intake-handoffs.cbor",
            )
        ]
    if core._sha256(cat_bytes) != catalog_digest:
        findings.append(
            _failure(
                "intake_handoff_catalog_digest_mismatch",
                None,
                "intake handoff catalog digest does not match manifest extension",
            )
        )
    try:
        entries = source_content.read_intake_catalog(cat_bytes)
    except core.VerifyError as exc:
        return [
            _failure(
                "intake_handoff_catalog_invalid",
                None,
                f"intake handoff catalog is invalid: {exc}",
            )
        ]
    findings.extend(_validate_original_context_joins(archive, cat_bytes, entries))
    seen_row: set[bytes] = set()
    for entry in entries:
        h = entry["intake_event_hash"]
        if h in seen_row:
            findings.append(
                _failure(
                    "intake_handoff_catalog_duplicate_event",
                    h,
                    "intake handoff catalog repeats an intake event hash",
                )
            )
        seen_row.add(h)
    for entry in entries:
        findings.extend(
            _validate_intake_entry(
                entry, payload_blobs, event_by_hash, require_protected_content=not publication
            )
        )
    return findings


def _validate_original_context_joins(
    archive: dict[str, bytes], cat_bytes: bytes, entries: list[dict[str, Any]]
) -> list[WosFinding]:
    """Supplied original/task associations; legacy rows carry none."""
    try:
        originals = source_content.protected_originals(cat_bytes, entries)
    except core.VerifyError as exc:
        return [_failure("intake_handoff_catalog_invalid", None, str(exc))]
    joined = [o for o in originals if o["original_context_proof"] is not None]
    if not joined:
        return []
    tasks: list[dict[str, Any]] = []
    signature_catalog = archive.get("062-signature-affirmations.cbor")
    if signature_catalog is not None:
        try:
            tasks = source_content.read_signature_catalog(signature_catalog)[1]
        except core.VerifyError:
            tasks = []
    findings = []
    for original in joined:
        error = source_content.original_context_error(original, tasks)
        if error is not None:
            findings.append(
                _failure(
                    "source_original_context_join_invalid",
                    original["intake_event_hash"],
                    error,
                )
            )
    return findings


def _validate_intake_entry(
    entry: dict[str, Any],
    payload_blobs: dict[bytes, bytes],
    event_by_hash: dict[bytes, core.EventDetails],
    *,
    require_protected_content: bool,
) -> list[WosFinding]:
    findings: list[WosFinding] = []
    intake_h = entry["intake_event_hash"]
    det = event_by_hash.get(intake_h)
    if det is None:
        return [
            _failure(
                "intake_event_unresolved",
                intake_h,
                "intake catalog references an event absent from the export",
            )
        ]
    if det.event_type != WOS_INTAKE_ACCEPTED_EVENT_TYPE:
        return [
            _failure(
                "intake_event_type_mismatch",
                intake_h,
                "intake catalog event is not a WOS intakeAccepted event",
            )
        ]
    payload = core._readable_payload_bytes(det, payload_blobs)
    if payload is None:
        return [
            _failure(
                "intake_payload_unreadable",
                intake_h,
                "intakeAccepted payload is not readable",
            )
        ]
    try:
        intake_record = _parse_intake_accepted_record(
            payload, WOS_INTAKE_ACCEPTED_EVENT_TYPE
        )
    except core.VerifyError as exc:
        return [
            _failure(
                "intake_payload_invalid",
                intake_h,
                f"intakeAccepted payload is invalid: {exc}",
            )
        ]
    if not core._intake_entry_matches_record(entry, intake_record):
        findings.append(
            _failure(
                "intake_handoff_mismatch",
                intake_h,
                "intake handoff fields do not match the intakeAccepted record",
            )
        )
    locator = entry["protected_response"]
    if locator is None:
        ok, err_detail = core._response_hash_matches(
            entry["handoff"]["response_hash"], entry["response_bytes"]
        )
        if err_detail is not None:
            findings.append(
                _failure(
                    "intake_handoff_catalog_invalid",
                    intake_h,
                    f"intake handoff response hash is invalid: {err_detail}",
                )
            )
        elif not ok:
            findings.append(
                _failure(
                    "intake_response_hash_mismatch",
                    intake_h,
                    "intake handoff response hash does not match response bytes",
                )
            )
    else:
        findings.extend(
            _protected_response_findings(
                locator,
                intake_h,
                "intake handoff",
                entry["handoff"]["response_ref"],
                require_protected_content,
                entry["handoff"]["response_hash"],
            )
        )

    handoff = entry["handoff"]
    mode = handoff["initiation_mode"]
    case_created_hash = entry["case_created_event_hash"]
    if mode == "workflowInitiated":
        if case_created_hash is not None:
            findings.append(
                _failure(
                    "case_created_handoff_mismatch",
                    intake_h,
                    "workflowInitiated handoff must not carry caseCreated event hash",
                )
            )
        return findings
    if mode != "publicIntake":
        findings.append(
            _failure(
                "intake_handoff_catalog_invalid",
                intake_h,
                "intake handoff initiationMode is unsupported",
            )
        )
        return findings
    if case_created_hash is None:
        findings.append(
            _failure(
                "case_created_handoff_mismatch",
                intake_h,
                "publicIntake handoff must carry caseCreated event hash",
            )
        )
        return findings
    case_details = event_by_hash.get(case_created_hash)
    if case_details is None:
        findings.append(
            _failure(
                "case_created_event_unresolved",
                case_created_hash,
                "caseCreated event hash is absent from the export",
            )
        )
        return findings
    if case_details.event_type != WOS_CASE_CREATED_EVENT_TYPE:
        findings.append(
            _failure(
                "case_created_event_type_mismatch",
                case_created_hash,
                "caseCreated hash does not reference a WOS caseCreated event",
            )
        )
        return findings
    case_payload = core._readable_payload_bytes(case_details, payload_blobs)
    if case_payload is None:
        findings.append(
            _failure(
                "case_created_payload_unreadable",
                case_created_hash,
                "caseCreated payload is not readable",
            )
        )
        return findings
    try:
        case_record = _parse_case_created_record(
            case_payload, WOS_CASE_CREATED_EVENT_TYPE
        )
    except core.VerifyError as exc:
        findings.append(
            _failure(
                "case_created_payload_invalid",
                case_created_hash,
                f"caseCreated payload is invalid: {exc}",
            )
        )
        return findings
    if not core._case_created_record_matches_handoff(entry, intake_record, case_record):
        findings.append(
            _failure(
                "case_created_handoff_mismatch",
                case_created_hash,
                "caseCreated fields do not match the intake handoff",
            )
        )
    return findings


def _validate_open_clock_export(
    archive: dict[str, bytes],
    manifest_map: dict,
    generated_at: core.TrellisTimestamp,
) -> list[WosFinding]:
    exts = core._map_lookup_optional_extensions(manifest_map)
    if exts is None or OPEN_CLOCKS_EXPORT_EXTENSION not in exts:
        return []
    catalog_bytes = archive.get(OPEN_CLOCKS_MEMBER)
    if catalog_bytes is None:
        return []
    try:
        catalog = core._parse_open_clocks_catalog(catalog_bytes)
    except core.VerifyError:
        return []
    if catalog["sealed_at"] != generated_at:
        return []
    return [
        _advisory(
            "open_clock_overdue:" + row["clock_id"] + ":" + core._hex(row["origin_event_hash"]),
            row["origin_event_hash"],
            "open statutory clock deadline is before export sealed_at",
        )
        for row in catalog["open_clocks"]
        if row["computed_deadline"] < catalog["sealed_at"]
    ]


def _parse_clock_record(payload_bytes: bytes, event_type: str) -> Optional[dict[str, Any]]:
    value = core._decode_value(payload_bytes)
    if not isinstance(value, dict):
        raise core.VerifyError("clock record root is not a map")
    payload_event = str(core._map_lookup_str(value, "event"))
    if payload_event != event_type:
        raise core.VerifyError("clock payload event does not match envelope event")
    data_value = value.get("data")
    if not isinstance(data_value, dict):
        raise core.VerifyError("clock record data is not a map")
    if event_type == WOS_GOVERNANCE_CLOCK_STARTED_EVENT_TYPE:
        calendar_ref = data_value.get("calendarRef")
        if calendar_ref is not None and not isinstance(calendar_ref, str):
            raise core.VerifyError("calendarRef must be a string or null")
        return {
            "clockId": str(core._map_lookup_str(data_value, "clockId")),
            "clockKind": str(core._map_lookup_str(data_value, "clockKind")),
            "calendarRef": calendar_ref,
        }
    if event_type != WOS_GOVERNANCE_CLOCK_RESOLVED_EVENT_TYPE:
        return None
    return {
        "clockId": str(core._map_lookup_str(data_value, "clockId")),
        "resolution": str(core._map_lookup_str(data_value, "resolution")),
    }


def _validate_clock_segments(
    events: list[core.ParsedSign1],
    payload_blobs: dict[bytes, bytes],
) -> list[WosFinding]:
    active: dict[str, dict[str, Any]] = {}
    paused: dict[str, dict[str, Any]] = {}
    findings: list[WosFinding] = []
    for event in events:
        try:
            details = core._decode_event_details(event)
        except core.VerifyError:
            continue
        # Spec contract (`trellis/specs/wos-trellis-verification.md` §3):
        # clock semantics gate on `event_type`, not on payload shape. A
        # non-clock event whose payload happens to deserialize as a clock
        # record MUST NOT participate in segment validation.
        if details.event_type not in (
            WOS_GOVERNANCE_CLOCK_STARTED_EVENT_TYPE,
            WOS_GOVERNANCE_CLOCK_RESOLVED_EVENT_TYPE,
        ):
            continue
        try:
            payload_bytes = core._readable_payload_bytes(details, payload_blobs)
            if payload_bytes is None:
                continue
            clock_record = _parse_clock_record(payload_bytes, details.event_type)
        except core.VerifyError:
            continue
        if clock_record is None:
            continue
        clock_id = clock_record["clockId"]
        if details.event_type == WOS_GOVERNANCE_CLOCK_STARTED_EVENT_TYPE:
            paused_segment = paused.pop(clock_id, None)
            if paused_segment is not None and (
                paused_segment["clockKind"] != clock_record["clockKind"]
                or paused_segment["calendarRef"] != clock_record["calendarRef"]
            ):
                findings.append(
                    _failure(
                        "clock_calendar_mismatch",
                        details.canonical_event_hash,
                        "resumed clock does not match paused clock kind or calendar reference",
                    )
                )
            active[clock_id] = {
                "clockKind": clock_record["clockKind"],
                "calendarRef": clock_record["calendarRef"],
            }
        elif clock_record["resolution"] == CLOCK_RESOLUTION_PAUSED:
            segment = active.pop(clock_id, None)
            if segment is not None:
                paused[clock_id] = segment
        else:
            active.pop(clock_id, None)
            paused.pop(clock_id, None)
    return findings


# ---------------------------------------------------------------
# WOS/Formspec implementation of the Trellis Core
# `ResponseProofResolver` Protocol. Reads consumer-domain field
# names (`data.signedPayloadDigest`, `data.signedPayloadDigestAlgorithm`,
# legacy `data.formspecResponseRef`, `data.signerId`) out of opaque
# payload bytes and returns a neutral `CertificateResponseProof` (or
# principal-ref string) to Trellis Core, or `None` if the payload is
# not a signing-event payload this resolver knows how to interpret.
#
# Mirror of Rust `trellis_verify_wos::WosFormspecResolver`. Phase N flips
# the malformed-digest branch from silent-skip to fail-closed
# `MalformedResponseDigestError`.
# ---------------------------------------------------------------


class WosFormspecResolver:
    """WOS/Formspec consumer-domain implementation of the Core
    `ResponseProofResolver` Protocol. Stateless; instantiate per-call.
    """

    def resolve(
        self, payload_bytes: bytes
    ) -> Optional[core.CertificateResponseProof]:
        try:
            value = core._decode_value(payload_bytes)
            if not isinstance(value, dict):
                return None
            data = core._map_lookup_map(value, "data")
        except core.VerifyError:
            return None

        # Keep this resolver intentionally narrower than the full
        # SignatureAffirmation parser: certificate response-proof checks only
        # need the response digest fields, and older ADR 0007 fixtures predate
        # later signed-act fields such as `signingActId`.
        if data.get("signedPayloadDigestAlgorithm") == "sha-256":
            digest_text = data.get("signedPayloadDigest")
            if isinstance(digest_text, str):
                try:
                    digest = core._parse_sha256_hex(digest_text)
                except (core.VerifyError, ValueError) as exc:
                    raise core.MalformedResponseDigestError(
                        f"signedPayloadDigest {digest_text!r} does not match "
                        f"sha-256 hex format (expected 64 hex chars)"
                    ) from exc
                return core.CertificateResponseProof(response_hash=digest)

        response_ref = data.get("formspecResponseRef")
        if not isinstance(response_ref, str):
            return None
        try:
            digest = core._parse_sha256_prefix_text(response_ref)
        except (core.VerifyError, ValueError):
            return None
        return core.CertificateResponseProof(response_hash=digest)

    def resolve_principal_ref(self, payload_bytes: bytes) -> Optional[str]:
        try:
            value = core._decode_value(payload_bytes)
            if not isinstance(value, dict):
                return None
            data = core._map_lookup_map(value, "data")
        except core.VerifyError:
            return None
        signer_id = data.get("signerId")
        if isinstance(signer_id, str):
            return signer_id
        return None


def _optional_str(value: Any) -> Optional[str]:
    """Return the string value or None if absent/null."""
    if value is None:
        return None
    if isinstance(value, str):
        return value
    return None


def _optional_text_field(data: dict[str, Any], key: str) -> Optional[str]:
    value = data.get(key)
    if value is None:
        return None
    if isinstance(value, str):
        return value
    raise core.VerifyError(f"{key} must be text")


def _parse_signature_affirmation_record(
    payload_bytes: bytes, expected_event: str
) -> dict[str, Any]:
    """Reads WOS-domain SignatureAffirmation record fields from an
    opaque payload. Moved here from `verify.py` per the Trellis Core
    dependency-inversion boundary: Core MUST NOT inspect WOS field
    names directly (ADR 0004).
    """
    v = core._decode_value(payload_bytes)
    if not isinstance(v, dict):
        raise core.VerifyError("signature affirmation payload root is not a map")
    _require_event(v, expected_event, "signature affirmation")
    data = core._map_lookup_map(v, "data")
    pr = data.get("profileRef")
    pk = data.get("profileKey")
    ib = core._map_lookup_map(data, "identityBinding")
    cr = core._map_lookup_map(data, "consentReference")
    return {
        "signer_id": str(core._map_lookup_str(data, "signerId")),
        "role_id": str(core._map_lookup_str(data, "roleId")),
        "role": str(core._map_lookup_str(data, "role")),
        "document_id": str(core._map_lookup_str(data, "documentId")),
        "document_ref": data.get("documentRef"),
        "document_hash": str(core._map_lookup_str(data, "documentHash")),
        "document_hash_algorithm": str(
            core._map_lookup_str(data, "documentHashAlgorithm")
        ),
        "signed_at": str(core._map_lookup_str(data, "signedAt")),
        "identity_binding": ib,
        "consent_reference": cr,
        "signature_provider": str(core._map_lookup_str(data, "signatureProvider")),
        "ceremony_id": str(core._map_lookup_str(data, "ceremonyId")),
        "source_signature_system": _optional_str(
            data.get("sourceSignatureSystem")
        ),
        "source_signature_id": _optional_str(
            data.get("sourceSignatureId")
        ),
        "signed_payload_digest": _optional_str(
            data.get("signedPayloadDigest")
        ),
        "signed_payload_digest_algorithm": _optional_str(
            data.get("signedPayloadDigestAlgorithm")
        ),
        "signing_intent": _optional_str(
            data.get("signingIntent")
        ),
        "profile_ref": str(pr) if isinstance(pr, str) else None,
        "profile_key": str(pk) if isinstance(pk, str) else None,
        "source_response_ref": core._map_lookup_str_alias(
            data, "sourceResponseRef", "formspecResponseRef"
        ),
        "signing_act_id": _optional_text_field(data, "signingActId"),
        "presentation_hash": str(core._map_lookup_str(data, "presentationHash")),
        "primitive_verification": data.get("primitiveVerification"),
        "witnessed_signature_ref": _optional_str(data.get("witnessedSignatureRef")),
    }


def _parse_signature_admission_failed_record(
    payload_bytes: bytes, expected_event: str
) -> dict[str, Any]:
    v = core._decode_value(payload_bytes)
    if not isinstance(v, dict):
        raise core.VerifyError("signature admission-failed payload root is not a map")
    _require_event(v, expected_event, "signature admission failed")
    data = core._map_lookup_map(v, "data")
    evidence = core._map_lookup_map(data, "evidenceBindings")
    return {
        "reason": str(core._map_lookup_str(data, "reason")),
        "response_id": str(core._map_lookup_str(evidence, "responseId")),
        "signed_payload_digest": str(
            core._map_lookup_str(evidence, "signedPayloadDigest")
        ),
        "signature_id": str(core._map_lookup_str(evidence, "signatureId")),
        "signing_intent": str(core._map_lookup_str(evidence, "signingIntent")),
        "signer_id": _optional_str(data.get("signerId")),
        "emitted_at": str(core._map_lookup_str(data, "emittedAt")),
    }


def _signature_affirmation_response_digest(record: dict[str, Any]) -> bytes:
    """Returns the response digest bytes referenced by a
    SignatureAffirmation record. Reads `signedPayloadDigest` (preferred)
    or legacy `formspecResponseRef`/`sourceResponseRef`."""
    if record.get("signed_payload_digest_algorithm") == "sha-256":
        return core._parse_sha256_hex(str(record["signed_payload_digest"]))
    legacy = record.get("source_response_ref")
    if isinstance(legacy, str):
        return core._parse_sha256_prefix_text(legacy)
    raise core.VerifyError("signature affirmation has no sha-256 response digest")


def _parse_intake_accepted_record(
    payload_bytes: bytes, expected_event: str
) -> dict[str, Any]:
    """Reads WOS-domain intakeAccepted fields from an opaque payload."""
    v = core._decode_value(payload_bytes)
    if not isinstance(v, dict):
        raise core.VerifyError("intake accepted payload root is not a map")
    _require_event(v, expected_event, "intake accepted")
    data = core._map_lookup_map(v, "data")
    case_ref = str(core._map_lookup_str(data, "caseRef"))
    outputs = core._map_lookup_array(v, "outputs")
    output_case_ref = core._first_array_text(outputs)
    if output_case_ref is None:
        raise core.VerifyError("intake accepted outputs array is missing or empty")
    if output_case_ref != case_ref:
        raise core.VerifyError("intake accepted outputs[0] does not match data.caseRef")
    return {
        "intake_id": str(core._map_lookup_str(data, "intakeId")),
        "case_intent": str(core._map_lookup_str(data, "caseIntent")),
        "case_disposition": str(core._map_lookup_str(data, "caseDisposition")),
        "case_ref": case_ref,
        "definition_url": core._map_lookup_optional_text(data, "definitionUrl"),
        "definition_version": core._map_lookup_optional_text(data, "definitionVersion"),
    }


def _parse_case_created_record(
    payload_bytes: bytes, expected_event: str
) -> dict[str, Any]:
    """Reads WOS-domain caseCreated record fields from an opaque
    payload. Moved here from `verify.py` per the Trellis Core
    dependency-inversion boundary (ADR 0004): Core MUST NOT inspect
    WOS field names directly."""
    v = core._decode_value(payload_bytes)
    if not isinstance(v, dict):
        raise core.VerifyError("case created payload root is not a map")
    _require_event(v, expected_event, "case created")
    data = core._map_lookup_map(v, "data")
    case_ref = str(core._map_lookup_str(data, "caseRef"))
    outputs = core._map_lookup_array(v, "outputs")
    output_case_ref = core._first_array_text(outputs)
    if output_case_ref is None:
        raise core.VerifyError("case created outputs array is missing or empty")
    if output_case_ref != case_ref:
        raise core.VerifyError("case created outputs[0] does not match data.caseRef")
    return {
        "case_ref": case_ref,
        "intake_handoff_ref": str(core._map_lookup_str(data, "intakeHandoffRef")),
        "formspec_response_ref": str(core._map_lookup_str(data, "formspecResponseRef")),
        "validation_report_ref": str(core._map_lookup_str(data, "validationReportRef")),
        "ledger_head_ref": str(core._map_lookup_str(data, "ledgerHeadRef")),
        "initiation_mode": str(core._map_lookup_str(data, "initiationMode")),
    }


def _require_event(value: dict[str, Any], expected: str, label: str) -> None:
    if "event" not in value:
        raise core.VerifyError("missing `event` value")
    event_value = value["event"]
    if not isinstance(event_value, str):
        raise core.VerifyError("`event` is not a text string")
    event = event_value
    if event != expected:
        raise core.VerifyError(f"{label} payload event is not {expected}")

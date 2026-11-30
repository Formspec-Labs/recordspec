"""Exercise actor corroboration using the retained neutral signing evidence."""

from base64 import b64decode
from copy import deepcopy
from hashlib import sha256
import json
from pathlib import Path
from zipfile import ZipFile

import cbor2
from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
import pytest

from trellis_py import verify as core, verify_wos as wos
from trellis_py._cbor_canonical import encode_canonical_cbor_value as encode
from trellis_py.append import _derive_kid, append_event
from trellis_py.codec import domain_separated_sha256
from trellis_py.constants import SUITE_ID_PHASE_1
from trellis_py.formspec_attestation import sign_formspec_attestation


def test_actor_signs_after_append_and_separate_issuer_seals_event(tmp_path):
    fixtures = Path(__file__).resolve().parents[2] / "fixtures"
    issuer = (fixtures / "vectors/_keys/issuer-001.cose_key").read_bytes()
    # This public test seed belongs to RESPONSE_KEY in gen_offline_signing_evidence.py.
    applicant = Ed25519PrivateKey.from_private_bytes(bytes([0x31]) * 32)
    issuer_pub = cbor2.loads(issuer)[-2]
    applicant_pub = applicant.public_key().public_bytes_raw()
    assert issuer_pub != applicant_pub
    registry = encode(
        [
            {
                "kid": _derive_kid(SUITE_ID_PHASE_1, key),
                "pubkey": key,
                "status": 0,
                "valid_to": None,
            }
            for key in (issuer_pub, applicant_pub)
        ]
    )
    with ZipFile(fixtures / "proof-report/signed-certificate.zip") as archive:
        member = next(
            name for name in archive.namelist() if name.endswith("/010-events.cbor")
        )
        template = cbor2.loads(cbor2.loads(archive.read(member))[0].value[2])
    del template["author_event_hash"]
    original = template["payload_ref"]["ciphertext"]
    scope = b"urn:test:formspec-corroboration"
    timestamp = core.TrellisTimestamp(*template["header"]["authored_at"])
    events = []

    def append(event_type, payload, extensions=None):
        authored = deepcopy(template)
        authored.update(
            ledger_scope=scope,
            sequence=len(events),
            prev_hash=events[-1].canonical_event_hash if events else None,
            extensions=extensions,
            idempotency_key=event_type.encode(),
            content_hash=domain_separated_sha256("trellis-content-v1", payload),
        )
        authored["payload_ref"]["ciphertext"] = payload
        authored["header"]["event_type"] = event_type.encode()
        events.append(append_event(issuer, encode(authored)))

    def ledger():
        return cbor2.dumps(
            [cbor2.loads(e.signed_event) for e in events], canonical=True
        )

    identity_type = wos.WOS_IDENTITY_ATTESTATION_EVENT_TYPE
    append(
        identity_type,
        encode({"subject": "applicant"}),
        {identity_type: {"subject": "applicant"}},
    )
    append(wos.WOS_SIGNATURE_AFFIRMATION_EVENT_TYPE, original)
    data = cbor2.loads(original)["data"]
    evidence = json.loads(
        (fixtures / "proof-report/signing-evidence.json").read_bytes()
    )
    (proof,) = (
        row for row in evidence["signingActs"] if row["actId"] == data["signingActId"]
    )
    response = b64decode(proof["responseBytes"])
    assert data["sourceResponseRef"] == "sha256:" + sha256(response).hexdigest()
    inputs = dict(
        ledger=ledger(),
        signing_key_registry=registry,
        expected_scope=scope,
        identity_position=0,
        affirmation_position=1,
        verified_response=response,
        verified_signed_payload=b64decode(proof["signedPayloadBytes"]),
        actor="applicant",
        intent=data["signingIntent"],
        attestation_id="urn:test:corroboration",
        attested_at=timestamp,
        actor_key=applicant,
    )
    uca = sign_formspec_attestation(**inputs)
    assert uca["extensions"]["signatureValue"] == b64decode(proof["coseSign1"])
    assert uca["attested_event_hash"] == events[1].canonical_event_hash
    assert uca["identity_attestation_ref"] == events[0].canonical_event_hash
    with pytest.raises(InvalidSignature):
        sign_formspec_attestation(
            **(
                inputs
                | {
                    "actor_key": Ed25519PrivateKey.from_private_bytes(
                        cbor2.loads(issuer)[-4]
                    )
                }
            )
        )
    with pytest.raises(ValueError, match="full Response"):
        sign_formspec_attestation(**(inputs | {"verified_response": response + b" "}))
    with pytest.raises(ValueError, match="precede"):
        sign_formspec_attestation(**(inputs | {"identity_position": 1}))
    kind = core.USER_CONTENT_ATTESTATION_EVENT_EXTENSION
    append(kind, encode(uca["extensions"]), {kind: uca})
    result = wos.verify_tampered_ledger(registry, ledger())
    assert result.integrity_verified, result
    (attestation,) = result.trellis.user_content_attestations
    assert attestation.signature_verified and attestation.key_active
    assert attestation.identity_resolved and attestation.chain_position_resolved
    (tmp_path / "ledger.cbor").write_bytes(ledger())
    (tmp_path / "registry.cbor").write_bytes(registry)

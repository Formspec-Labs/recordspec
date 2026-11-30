"""Actor-side Formspec corroboration after a WOS affirmation has reached Trellis."""

from __future__ import annotations

from base64 import b64decode
from hashlib import sha256
import json

import cbor2

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from trellis_py import verify as core, verify_wos as wos
from trellis_py.append import _derive_kid
from trellis_py.codec import domain_separated_sha256, sig_structure_bytes
from trellis_py.constants import SUITE_ID_PHASE_1


def sign_formspec_attestation(
    *,
    ledger: bytes,
    signing_key_registry: bytes,
    expected_scope: bytes,
    identity_position: int,
    affirmation_position: int,
    verified_response: bytes,
    verified_signed_payload: bytes,
    actor: str,
    intent: str,
    attestation_id: str,
    attested_at: core.TrellisTimestamp,
    actor_key: Ed25519PrivateKey,
) -> dict:
    """Sign the selected ledger event with the applicant's registered signing key.

    The caller authenticates the registry, the actor's key and the Formspec
    Response with their respective owners, and obtains the actor's confirmation
    for this scope, act and intent. The return value belongs under the registered
    event extension. Its enclosing event must use precisely the supplied time.
    """
    if not actor or not attestation_id or not core._is_syntactically_valid_uri(intent):
        raise ValueError(
            "attestation needs an actor, identifier and signing intent URI"
        )
    if core._is_operator_uri(actor) or wos._is_wos_operator_uri(actor):
        raise ValueError("operator cannot act as the user-content attestor")
    if not wos.verify_tampered_ledger(signing_key_registry, ledger).integrity_verified:
        raise ValueError("affirmation prefix failed verification")
    events = core._parse_sign1_array(ledger)
    if not 0 <= identity_position < affirmation_position < len(events):
        raise ValueError("identity must precede the selected affirmation")
    identity, host = (
        core._decode_event_details(
            events[i], wos._is_wos_identity_attestation_event_type
        )
        for i in (identity_position, affirmation_position)
    )
    if (
        host.scope != expected_scope
        or identity.scope != expected_scope
        or identity.identity_attestation_subject != actor
        or host.event_type != wos.WOS_SIGNATURE_AFFIRMATION_EVENT_TYPE
        or host.payload_ref_inline is None
    ):
        raise ValueError(
            "identity or affirmation does not match the selected scope and actor"
        )
    record = wos._parse_signature_affirmation_record(
        host.payload_ref_inline, host.event_type
    )
    if (
        record["signer_id"] != actor
        or record["signing_intent"] != intent
        or record["source_response_ref"]
        != "sha256:" + sha256(verified_response).hexdigest()
    ):
        raise ValueError(
            "affirmation does not bind this actor, intent and full Response"
        )
    response = json.loads(
        verified_response.removeprefix(b"formspec.response.handoff.v1\0")
    )
    signatures = [
        sig
        for sig in response["authoredSignatures"]
        if sig["signerId"] == actor
        and sig["signingIntent"] == intent
        and sig["signingActId"] == record["signing_act_id"]
        and (
            record["source_signature_id"] is None
            or sig["signatureId"] == record["source_signature_id"]
        )
    ]
    if len(signatures) != 1:
        raise ValueError("affirmation must identify exactly one authored signature")
    signature_bytes = b64decode(signatures[0]["signatureValue"], validate=True)
    if record["signed_payload_digest"] != sha256(verified_signed_payload).hexdigest():
        raise ValueError("affirmation does not bind the verified signing preimage")
    cose = core._decode_value(signature_bytes)
    if not isinstance(cose, cbor2.CBORTag) or cose.tag != 18 or len(cose.value) != 4:
        raise ValueError("expected the authored COSE_Sign1")
    protected, unprotected, detached, original = cose.value
    header = core._decode_value(protected)
    if (
        unprotected
        or detached is not None
        or header.get(1) != -8
        or header.get(-65540) != "urn:formspec:sig-method:ed25519-cose-sign1@1"
    ):
        raise ValueError("expected a detached Ed25519 Formspec signature")
    # This adapter supports an actor using the same key for both acts; possession
    # of an unrelated archive or receipt key must never authorize corroboration.
    actor_key.public_key().verify(
        original, sig_structure_bytes(protected, verified_signed_payload)
    )
    public_key = actor_key.public_key().public_bytes_raw()
    kid = _derive_kid(SUITE_ID_PHASE_1, public_key)
    entry = core._parse_signing_key_registry(signing_key_registry).get(kid)
    if entry is None or entry.public_key != public_key or entry.status != 0:
        raise ValueError("actor signing key must be active in the selected registry")
    preimage = core._compute_user_content_attestation_preimage(
        attestation_id,
        host.canonical_event_hash,
        host.sequence,
        actor,
        identity.canonical_event_hash,
        intent,
        attested_at,
    )
    digest = domain_separated_sha256(core.USER_CONTENT_ATTESTATION_DOMAIN, preimage)
    return {
        "attestation_id": attestation_id,
        "attested_event_hash": host.canonical_event_hash,
        "attested_event_position": host.sequence,
        "attestor": actor,
        "identity_attestation_ref": identity.canonical_event_hash,
        "signing_intent": intent,
        "attested_at": [attested_at.seconds, attested_at.nanos],
        "signature": actor_key.sign(digest),
        "signing_kid": kid,
        "extensions": {"signatureValue": signature_bytes},
    }

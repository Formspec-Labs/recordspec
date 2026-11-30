"""Build the signed v2 certificate and independent trust inputs for fs-4ath tests.

Run this script in the same Python environment as the Trellis vector generators.
It derives a new export from the v2 certificate vector without changing that vector.
All signing seeds in this generator are test-only.
"""

from base64 import b64encode
from datetime import datetime, timedelta
from hashlib import sha256
from io import BytesIO
import json
from pathlib import Path
from zipfile import ZipFile

import cbor2
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from _lib.byte_utils import (
    ALG_EDDSA,
    CBOR_TAG_COSE_SIGN1,
    COSE_LABEL_ALG,
    COSE_LABEL_KID,
    dcbor,
    deterministic_zipinfo,
    domain_separated_sha256,
)

VECTORS = Path(__file__).resolve().parents[1]
SOURCE = VECTORS / "export" / "015-certificate-v2-distinct-responses" / "expected-export.zip"
OUTPUT = VECTORS.parent / "proof-report"
RESPONSE_KEY = Ed25519PrivateKey.from_private_bytes(bytes([0x31]) * 32)
RECEIPT_KEY = Ed25519PrivateKey.from_private_bytes(bytes([0x32]) * 32)
OPERATOR_KEY = Ed25519PrivateKey.from_private_bytes(bytes([0x33]) * 32)
RESPONSE_KID = b"fixture-response-key"
RECEIPT_KID = b"fixture-receipt-key"
OPERATOR = "urn:test:proof-report-operator"
SIGNATURE_METHOD = "urn:formspec:sig-method:ed25519-cose-sign1@1"
RECEIPT_METHOD = "urn:formspec:receipt-method:ed25519-cose-sign1@1"
CERTIFICATE_V2 = "trellis.certificate-of-completion.v2"
HTML = b'<!doctype html><html lang="en"><title>Certificate of completion</title><h1>Certificate of completion</h1><p>urn:test:certificate</p></html>\n'


def b64(value):
    return b64encode(value).decode("ascii")


def jcs(value):
    # This fixture uses ASCII strings, booleans and objects only.
    return json.dumps(value, sort_keys=True, separators=(",", ":")).encode("ascii")


def sign1(key, protected, preimage, *, detached=False):
    # RFC 9052 §4.4 signs the payload even when it is omitted from the COSE tag.
    signature = key.sign(dcbor(["Signature1", protected, b"", preimage]))
    payload = None if detached else preimage
    return cbor2.CBORTag(CBOR_TAG_COSE_SIGN1, [protected, {}, payload, signature])


def detached_sign1(key, kid, method, preimage):
    protected = dcbor({COSE_LABEL_ALG: ALG_EDDSA, COSE_LABEL_KID: kid, -65540: method})
    return dcbor(sign1(key, protected, preimage, detached=True))


def make_evidence(affirmation, index):
    response_id = "response-" + affirmation["sourceSignatureId"]
    signed_at = affirmation["signedAt"]
    intent = affirmation["signingIntent"]
    response = {
        "$formspecResponse": "1.0", "id": response_id,
        "definitionUrl": "https://example.org/forms/fixture",
        "definitionVersion": "1.0.0", "status": "completed",
        "authored": signed_at, "data": {"agreed": True},
    }
    payload = b"formspec.response.signed-payload.v1\0" + jcs(response)
    digest = sha256(payload).digest()
    signature = detached_sign1(RESPONSE_KEY, RESPONSE_KID, SIGNATURE_METHOD, payload)
    receipt = {
        "result": "verified", "method": SIGNATURE_METHOD, "methodRegistryVersion": "1.1.0",
        "adapter": {"id": "urn:formspec:adapter:ring@1", "version": "1.0.0"},
        "key": {"ref": b64(RESPONSE_KID)},
        "verifiedAt": (datetime.fromisoformat(signed_at) + timedelta(seconds=index + 1)).isoformat(),
    }
    receipt_preimage = b"formspec.verification.receipt.v1\0" + jcs(receipt)
    cose = detached_sign1(RECEIPT_KEY, RECEIPT_KID, RECEIPT_METHOD, receipt_preimage)
    receipt["receiptBytes"] = b64(cose)
    response["authoredSignatures"] = [{
        "signatureId": affirmation["sourceSignatureId"], "signingActId": affirmation["signingActId"],
        "documentId": affirmation["documentId"], "documentRef": affirmation["documentRef"],
        "witnessedSignatureRef": None, "signingIntent": intent, "signatureValue": b64(signature),
        "signerId": affirmation["signerId"], "signerName": "Fixture Applicant",
        "consentAccepted": True, "consentTextRef": "urn:test:consent", "consentVersion": "1.0.0",
        "affirmationText": "I agree.", "documentHash": affirmation["documentHash"],
        "documentHashAlgorithm": "sha-256", "signatureProvider": affirmation["signatureProvider"],
        "ceremonyId": affirmation["ceremonyId"], "verificationReceipt": receipt,
        "signedPayload": {
            "canonicalization": "formspec-response-signing-v1", "digestAlgorithm": "sha-256",
            "digest": digest.hex(), "responseId": response_id, "definitionUrl": response["definitionUrl"],
            "definitionVersion": response["definitionVersion"], "signedAt": signed_at, "signingIntent": intent,
        },
    }]
    response_bytes = b"formspec.response.handoff.v1\0" + jcs(response)
    affirmation["sourceResponseRef"] = "sha256:" + sha256(response_bytes).hexdigest()
    affirmation["signedPayloadDigest"] = digest.hex()
    affirmation["verificationReceipt"] = b64(cose)
    return {
        "actId": affirmation["signingActId"], "responseBytes": b64(response_bytes),
        "signedPayloadBytes": b64(payload), "coseSign1": b64(signature),
    }, {"actId": affirmation["signingActId"], "coseSign1": b64(cose)}, digest, cose


def replace_payload(event, body, data):
    name = "060-payloads/" + event["content_hash"].hex() + ".bin"
    event["payload_ref"]["ciphertext"] = body
    event["content_hash"] = domain_separated_sha256("trellis-content-v1", body)
    replacement = "060-payloads/" + event["content_hash"].hex() + ".bin"
    del data[name]
    data[replacement] = body


def rehash_event(scope, event):
    # Core §9.5 omits the author hash from its own preimage. §9.2 includes it.
    author_preimage = {key: value for key, value in event.items() if key != "author_event_hash"}
    event["author_event_hash"] = domain_separated_sha256("trellis-author-event-v1", dcbor(author_preimage))
    return domain_separated_sha256(
        "trellis-event-v1", dcbor({"version": 1, "ledger_scope": scope, "event_payload": event}),
    )


def certificate_attestation(certificate):
    # Core §19 certificate attestations sign the length-prefixed §9.1 preimage.
    authority_class = "new"
    domain = b"trellis-transition-attestation-v1"
    body = dcbor([certificate["certificate_id"], certificate["completed_at"], authority_class])
    preimage = len(domain).to_bytes(4, "big") + domain + len(body).to_bytes(4, "big") + body
    return {
        "authority": OPERATOR,
        "authority_class": authority_class,
        "signature": OPERATOR_KEY.sign(preimage),
    }


def rebuild_tree(data, manifest, event_hashes, issuer_key):
    # Core §11.3 splits the source's three leaves into a left pair and a right leaf.
    first, second, third = (
        domain_separated_sha256("trellis-merkle-leaf-v1", event_hash) for event_hash in event_hashes
    )
    left = domain_separated_sha256("trellis-merkle-interior-v1", first + second)
    root = domain_separated_sha256("trellis-merkle-interior-v1", left + third)

    checkpoints = cbor2.loads(data["040-checkpoints.cbor"])
    old_root = cbor2.loads(checkpoints[-1].value[2])["tree_head_hash"]
    head_digest = None
    signed_checkpoints = []
    for size, (tag, tree_head) in enumerate(zip(checkpoints, (first, left, root), strict=True), start=1):
        checkpoint = cbor2.loads(tag.value[2])
        assert checkpoint["tree_size"] == size, "expected a source checkpoint at each tree size"
        checkpoint["prev_checkpoint_hash"] = head_digest
        checkpoint["tree_head_hash"] = tree_head
        signed_checkpoints.append(sign1(issuer_key, tag.value[0], dcbor(checkpoint)))
        # Core §9.6 checkpoint digest.
        preimage = {"version": 1, "scope": manifest["scope"], "checkpoint_payload": checkpoint}
        head_digest = domain_separated_sha256("trellis-checkpoint-v1", dcbor(preimage))
    data["040-checkpoints.cbor"] = dcbor(signed_checkpoints)

    # Core §11.4 / RFC 6962 §2.1 paths list the nearest sibling first.
    inclusion_paths = ([second, third], [first, third], [left])
    inclusion = cbor2.loads(data["020-inclusion-proofs.cbor"])
    for index, proof in inclusion.items():
        assert proof["tree_size"] == 3
        proof.update(leaf_hash=(first, second, third)[index], audit_path=inclusion_paths[index])
    data["020-inclusion-proofs.cbor"] = dcbor(inclusion)
    consistency_paths = {1: [second, third], 2: [third]}
    consistency = cbor2.loads(data["025-consistency-proofs.cbor"])
    for proof in consistency:
        assert proof["to_tree_size"] == 3
        proof["proof_path"] = consistency_paths[proof["from_tree_size"]]
    data["025-consistency-proofs.cbor"] = dcbor(consistency)

    readme = data["098-README.md"].decode().replace(old_root.hex(), root.hex())
    readme = readme.replace(manifest["head_checkpoint_digest"].hex(), head_digest.hex())
    data["098-README.md"] = readme.encode()
    return root, head_digest


def assemble():
    with ZipFile(SOURCE) as source:
        data = {name.split("/", 1)[1]: source.read(name) for name in source.namelist()}
    members = list(data)
    issuer_cose_key = cbor2.loads((VECTORS / "_keys" / "issuer-001.cose_key").read_bytes())
    issuer_key = Ed25519PrivateKey.from_private_bytes(issuer_cose_key[-4])
    manifest_tag = cbor2.loads(data["000-manifest.cbor"])
    manifest = cbor2.loads(manifest_tag.value[2])
    scope = manifest["scope"]
    extensions = manifest["extensions"]
    original_events = cbor2.loads(data["010-events.cbor"])
    events = [cbor2.loads(tag.value[2]) for tag in original_events]
    certificate_event = events[-1]
    certificate = certificate_event["extensions"][CERTIFICATE_V2]
    certificate["extensions"] = {"wos.certificate-signing-evidence.v1": []}
    signing_acts, receipts, event_hashes = [], [], []
    catalog = cbor2.loads(data["062-signature-affirmations.cbor"])
    projection = cbor2.loads(data["066-signed-acts.cbor"])
    manifest_acts = cbor2.loads(data["068-signed-acts-manifest.cbor"])

    for index, (event, row) in enumerate(zip(events[:-1], catalog, strict=True)):
        record = cbor2.loads(event["payload_ref"]["ciphertext"])
        affirmation = record["data"]
        proof, receipt, digest, cose = make_evidence(affirmation, index)
        signing_acts.append(proof)
        receipts.append(receipt)
        replace_payload(event, dcbor(record), data)
        if index:
            event["prev_hash"] = event_hashes[-1]
        event_hash = rehash_event(scope, event)
        event_hashes.append(event_hash)
        certificate["signing_events"][index] = event_hash
        certificate["chain_summary"]["signer_display"][index]["response_ref"] = digest
        certificate["extensions"]["wos.certificate-signing-evidence.v1"].append({
            "signing_event_hash": event_hash, "verification_receipt": cose,
        })
        row.update(
            canonical_event_hash=event_hash, formspec_response_ref=affirmation["sourceResponseRef"],
            signed_payload_digest=digest.hex(),
        )
        for act in projection["acts"]:
            if act["act_id"] == affirmation["signingActId"]:
                act["bound"]["subject_hash"] = digest.hex()
                act["admission"]["signed_payload_digest"] = digest.hex()
                act["admission"]["source_response_ref"] = affirmation["sourceResponseRef"]
                act["source_refs"][0]["ref"] = event_hash
        manifest_acts[index][0] = event_hash

    data["062-signature-affirmations.cbor"] = dcbor(catalog)
    extensions["trellis.export.signature-affirmations.v1"]["signature_catalog_digest"] = sha256(data["062-signature-affirmations.cbor"]).digest()
    data["066-signed-acts.cbor"] = dcbor(projection)
    extensions["trellis.export.signed-acts.v1"]["catalog_digest"] = sha256(data["066-signed-acts.cbor"]).digest()
    data["068-signed-acts-manifest.cbor"] = dcbor(manifest_acts)
    extensions["trellis.export.signed-acts.manifest.v1"]["manifest_digest"] = sha256(data["068-signed-acts-manifest.cbor"]).digest()

    certificate_event["prev_hash"] = event_hashes[-1]
    replace_payload(certificate_event, HTML, data)
    certificate["presentation_artifact"].update(
        content_hash=domain_separated_sha256("trellis-presentation-artifact-v1", HTML),
        byte_length=len(HTML),
    )
    certificate["attestations"] = [certificate_attestation(certificate)]
    html_digest = sha256(HTML).digest()
    binding = certificate_event["extensions"]["trellis.evidence-attachment-binding.v1"]
    binding.update(
        byte_length=len(HTML), attachment_sha256="sha256:" + html_digest.hex(),
        payload_content_hash="sha256:" + certificate_event["content_hash"].hex(),
    )
    event_hashes.append(rehash_event(scope, certificate_event))
    attachments = cbor2.loads(data["061-attachments.cbor"])
    attachments[0].update(
        binding_event_hash=event_hashes[-1], byte_length=len(HTML),
        attachment_sha256=html_digest, payload_content_hash=certificate_event["content_hash"],
    )
    data["061-attachments.cbor"] = dcbor(attachments)
    extensions["trellis.export.attachments.v1"]["attachment_manifest_digest"] = sha256(data["061-attachments.cbor"]).digest()

    data["010-events.cbor"] = dcbor([
        sign1(issuer_key, tag.value[0], dcbor(event))
        for tag, event in zip(original_events, events, strict=True)
    ])
    root, head_digest = rebuild_tree(data, manifest, event_hashes, issuer_key)
    for field, member in [
        ("events_digest", "010-events.cbor"), ("checkpoints_digest", "040-checkpoints.cbor"),
        ("inclusion_proofs_digest", "020-inclusion-proofs.cbor"),
        ("consistency_proofs_digest", "025-consistency-proofs.cbor"),
    ]:
        manifest[field] = sha256(data[member]).digest()
    manifest["head_checkpoint_digest"] = head_digest
    seal = extensions["trellis.export.seal-fence.v1"]
    seal.update(events_digest=manifest["events_digest"], head_checkpoint_digest=head_digest)
    # Core §18.3e binds the seal to the last event of this export.
    attempt_preimage = {
        "bundle_scope": seal["bundle_scope"],
        "seal_version": seal["seal_version"],
        "high_water_sequence": seal["high_water_sequence"],
        "high_water_event_hash": event_hashes[-1],
    }
    seal["export_attempt_id"] = "sha256:" + domain_separated_sha256(
        "trellis-export-attempt-v1", dcbor(attempt_preimage),
    ).hex()
    data["000-manifest.cbor"] = dcbor(sign1(issuer_key, manifest_tag.value[0], dcbor(manifest)))

    # Core §18.1 keeps the archive member order and sorts the new payload names.
    payload_order = iter(sorted(member for member in data if member.startswith("060-payloads/")))
    root_dir = f"trellis-export-{scope.decode('ascii')}-{len(event_hashes)}-{root.hex()[:8]}"
    buffer = BytesIO()
    with ZipFile(buffer, "w") as archive:
        for member in members:
            name = next(payload_order) if member.startswith("060-payloads/") else member
            archive.writestr(deterministic_zipinfo(f"{root_dir}/{name}"), data[name])
        for info in archive.filelist:
            info.external_attr = 0  # zipfile fills in default permissions during writestr.

    authority = [{
        "authority": OPERATOR, "authorityClass": "new", "allowedPurpose": CERTIFICATE_V2,
        "publicKey": list(OPERATOR_KEY.public_key().public_bytes_raw()),
        "validFrom": [1792117115, 0], "validUntil": [1792117117, 0],
    }]
    evidence = {
        "signingKeys": [{"signerId": "applicant", "keyId": b64(RESPONSE_KID),
                         "publicKey": b64(RESPONSE_KEY.public_key().public_bytes_raw())}],
        "receiptKeys": [{"keyId": b64(RECEIPT_KID), "publicKey": b64(RECEIPT_KEY.public_key().public_bytes_raw())}],
        "signingActs": signing_acts, "custodyReceipts": receipts,
    }
    return buffer.getvalue(), authority, evidence


def main():
    bundle, authority, evidence = assemble()
    OUTPUT.mkdir(parents=True, exist_ok=True)
    (OUTPUT / "signed-certificate.zip").write_bytes(bundle)
    (OUTPUT / "certificate-authorities.json").write_text(json.dumps(authority, indent=2) + "\n")
    (OUTPUT / "signing-evidence.json").write_text(json.dumps(evidence, indent=2) + "\n")
    (OUTPUT / "certificate.html").write_bytes(HTML)


if __name__ == "__main__":
    main()

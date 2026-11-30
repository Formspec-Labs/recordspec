# Offline signing evidence

The WOS proof report can verify original Formspec signatures and deployment verification receipts supplied outside a Trellis export. The relying party selects the evidence file and its trusted public keys independently of the archive. Certificate operator keys are supplied separately. The proof report retains the wire shape defined in [proof-verification-report.schema.json](proof-verification-report.schema.json).

The evidence file is a JSON object with four arrays. Byte strings, including key identifiers, use standard base64.

| Array | Required row fields |
| --- | --- |
| `signingKeys` | `signerId`, `keyId`, `publicKey` (32-byte Ed25519 key) |
| `receiptKeys` | `keyId`, `publicKey` (32-byte deployment Ed25519 key) |
| `signingActs` | `actId`, `responseBytes`, `signedPayloadBytes`, `coseSign1` |
| `custodyReceipts` | `actId`, `coseSign1` |

An affirmation's `signingActId` selects the evidence and its `sourceSignatureId` selects the authored signature in the Response. When the affirmation omits that field, the authored signature must have the same `signingActId`. The verifier checks the full Response hash against the affirmation's `responseHash` or its `sha256:` content-addressed source Response reference. If both are present, they must agree. The response bytes are the exact JSON or Formspec response-handoff preimage that was hashed. The verifier independently checks the SHA-256 signed-payload digest, rebuilds the whole-Response signing preimage, and requires byte equality with the supplied preimage. The signer identity and the original COSE signing bytes must agree with the selected authored signature. The protected Ed25519 method and key identifier must match the configured signer key.

For receipt-bearing v1 and v2 certificates, the certificate payload's `extensions` map carries a `wos.certificate-signing-evidence.v1` array. Each row contains `signing_event_hash` (the 32-byte event hash in `signing_events`) and `verification_receipt` (the exact issued COSE bytes). A row may also carry `user_content_attestation_ref` (the 32-byte hash of a required user-content attestation event). The receipt must agree with the receipt in the verified Response and any receipt bytes recorded in the affirmation. The verifier reconstructs the detached Formspec receipt preimage using the shared canonicalization helper, checks the protected receipt method, and verifies the signature with the selected deployment receipt key. That key must be distinct from response and archive signing keys. The receipt body must report a successful verification using the original signing method and key. A supplied attestation reference must resolve to a verified attestation by the same signer over the signing affirmation that binds the exact Response. Its payload extension `signatureValue` must carry the original Formspec COSE signature bytes.

An absent trust input, original proof, or required receipt leaves the applicable verification incomplete. A mismatch, ambiguous binding, or failed cryptographic check invalidates it.

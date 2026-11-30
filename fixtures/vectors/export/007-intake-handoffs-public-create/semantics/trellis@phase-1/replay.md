# Trellis Phase 1 export verification

Read a deterministic STORED ZIP with one root and a
`trellis-export/1` manifest. Verify the manifest's Ed25519 COSE_Sign1
using its embedded signing-key history. Bind its member digests with
SHA-256 and verify the declared registry bytes before using event
type entries. Hash canonical CBOR event preimages in their ledger
scope under `trellis-event-v1`. Verify event signatures, sequence
and predecessor hashes. Verify checkpoint signatures and the
prefix roots against the inclusion and consistency proofs.

A pin change may retain the phase or advance along the recognized
Trellis phase lineage. A rejected transition leaves the active pin
unchanged. Export metadata cannot supply the active ledger pin.

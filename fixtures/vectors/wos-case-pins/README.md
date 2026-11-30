# Governed case version pins

These Rust and Python conformance inputs exercise Trellis Core §23.3.1.
Each top-level CBOR file contains a deterministic CBOR array of event rows. Each row
contains the registered event type, a 32-byte event hash for finding
localization, and the canonical CBOR bytes of the authored provenance
record. The tests supply these rows at the point where the substrate has
already resolved signed events and their readable payloads.

| File stem | Expected finding | Event index |
| --- | --- | --- |
| `pin-set` | None | |
| `pin-mutation-rejected` | `pin_mutation_rejected` | 1 |
| `valid-pin-transition` | None | |
| `missing-first-pin` | `pin_missing` | 0 |
| `missing-case-created-pin` | `pin_missing` | 1 |
| `migration-without-opening-pin` | `pin_missing` | 0 |
| `malformed-pin-with-cbor-metadata` | `pin_invalid` | 0 |
| `backwards-envelope-lineage` | `pin_transition_invalid` | 1 |
| `incompatible-envelope-lineage` | `pin_transition_invalid` | 1 |

Both rejected transitions are followed by a record restating the last
valid pin.

## Signed ZIPs

The ZIPs under `exports/` use the existing public test signing key.
`pre-pin-public-intake-007.zip` is the exact `expected-export.zip` from
`fixtures/vectors/export/007-intake-handoffs-public-create/` at commit
`34276362fa0b8d9f97bb74ba1f17d7b0d12b152a`. It preserves the original
Phase 1 public-intake case before the pin format was introduced.
`mirror-without-event-pins.zip` re-signs that archive with the pin mirror
and libraries from the pin-enabled 007. The ledger still has no pins,
so the signed declaration alone triggers `pin_missing`.
`valid-migration.zip` changes the Formspec Definition pin within Phase 1
and carries both versions' libraries. The other archives change the
opening or migration mirror, remove a library, or substitute its bytes.
The re-signed cases demonstrate that a valid manifest signature alone
cannot authorize a pin change or a replacement library.

Regenerate the event rows with `gen_wos_case_pins.py` and the generated
ZIPs with `gen_intake_export_007.py` in `../_generator/`.

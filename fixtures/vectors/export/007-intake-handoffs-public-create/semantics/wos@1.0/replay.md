# WOS case provenance verification, revision 1

Read the first anchored record's pin in ledger order. For WOS
provenance, the pin is `data.pin`. A `wos.kernel.case_created`
record repeats the active pin, including after an intake record.
A later supplied pin must equal the active pin.

Only `wos.kernel.migration_pin_changed` changes a pin in the same
chain. Its prior pin set must equal the active pin and its new set
must contain all four dimensions. The record requires an authorizing
actor, an authority basis, and a rationale. Verify the transition
before selecting the new version set. WOS owns migration authorization.

For public intake, match the `createGovernedCase` acceptance and case
creation to the same handoff, response references, and case identity.

# Formspec Response verification, revision 1

Resolve the intake handoff against the authored WOS event hash. Read the
handoff's Formspec Definition reference separately from the WOS kernel
reference on the intake record. Hash the Response's canonical JSON bytes
with SHA-256 and compare the digest against the accepted handoff's
`responseHash`. Resolve the response identity and the Definition
reference from the applicable response evidence. For a
protected response, first verify the original byte length and digest
against the signed locator before applying these checks.

The Definition version identifies the application document. Formspec
owns evaluation of the Definition and the response's field values.

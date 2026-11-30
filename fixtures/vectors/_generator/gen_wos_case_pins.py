"""Generate authored WOS event payload vectors for Core §23.3.1 (ADR 0071)."""

from pathlib import Path

from _lib.byte_utils import dcbor

OUT = Path(__file__).resolve().parent.parent / "wos-case-pins"
CREATED = "wos.kernel.case_created"
INTAKE = "wos.kernel.intake_accepted"
MIGRATED = "wos.kernel.migration_pin_changed"


def open_pin(version, phase):
    return {
        "formspec": {"definitionVersion": version},
        "wos": {"$wosWorkflowVersion": "1.0.0"},
        "trellis": {"envelopeVersion": phase, "conformanceClass": "core"},
    }


def migration_pin(pin):
    return {f"{group}.{key}": value for group, fields in pin.items()
            for key, value in fields.items()}


def migration(before, after):
    return {
        "priorPinSet": migration_pin(before),
        "newPinSet": migration_pin(after),
        "authorizingActorId": "actor:supervisor",
        "authorityBasis": {"kind": "uri", "value": "urn:policy:migration"},
        "migrationRationale": "Use the approved case definition.",
    }


def write(name, records):
    # Transport for the test corpus only. Each byte string is an authored
    # WOS provenance payload encoded independently under Core §5.
    events = [
        [kind, bytes([index]) * 32, dcbor({"event": kind, "data": data})]
        for index, (kind, data) in enumerate(records)
    ]
    (OUT / f"{name}.cbor").write_bytes(dcbor(events))


def main():
    old = open_pin("1.0.0", "phase-1")
    new = open_pin("2.0.0", "phase-2")
    initial = (CREATED, {"pin": old})
    upgraded = (INTAKE, {"pin": new})
    write("pin-set", [initial, (INTAKE, {})])
    write("pin-mutation-rejected", [initial, upgraded])
    write("valid-pin-transition", [initial, (MIGRATED, migration(old, new)), upgraded])
    write("missing-first-pin", [(INTAKE, {}), initial])
    write("missing-case-created-pin", [(INTAKE, {"pin": old}), (CREATED, {})])
    write("migration-without-opening-pin", [(MIGRATED, migration(old, new))])
    write("malformed-pin-with-cbor-metadata", [
        (CREATED, {"pin": None, "metadata": {b"\x01": "opaque"}}),
    ])
    write("backwards-envelope-lineage", [
        (CREATED, {"pin": new}),
        (MIGRATED, migration(new, old)),
        upgraded,
    ])
    write("incompatible-envelope-lineage", [
        initial,
        (MIGRATED, migration(old, open_pin("2.0.0", "phase-5"))),
        (INTAKE, {"pin": old}),
    ])


if __name__ == "__main__":
    main()

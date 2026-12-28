# SPDX-License-Identifier: AGPL-3.0-or-later
"""Read-only source review. Callers must separately validate each installed artifact."""

from .contract import ARTIFACT_FIELDS, ProtectionError, canonical_json, json_digest, validate_registry

REVIEWED = frozenset(
    (
        "70cee163a44e8605db16e1fc1c7b7fb7fe7fdbd675100e27f58abdf2d3fef03d",
        "05943269d830f6e3e23376dc79ecec58c884886aedbf75a2a69f2dba06935637",
    )
)


def _registry(doc, pin):
    if json_digest(doc) != pin or json_digest({k: doc[k] for k in ARTIFACT_FIELDS}) != doc["artifact_digest"]:
        raise ProtectionError("provenance_error")
    rows = validate_registry(doc["registry"])
    if json_digest(rows) != doc["registry_digest"]:
        raise ProtectionError("provenance_error")
    for row in rows:
        if doc["files"]["searx/engines/" + row["module"] + ".py"] != row["source_digest"]:
            raise ProtectionError("provenance_error")
        if row["engine"] == "quark" and row["profile"]["live_hold"] is not True:
            raise ProtectionError("capability_refused")
    return rows


def compare_sources(old, new, *, prior_digest, replacement_digest):
    """Compare a directional pair using independently reviewed canonical manifest pins."""
    try:
        if {old["registry_digest"], new["registry_digest"]} != REVIEWED:
            raise ProtectionError("provenance_error")
        for key in (
            "schema",
            "mode",
            "root",
            "contract",
            "config_digest",
            "shared_gid",
            "allowed_uids",
            "python_digest",
            "python_executable",
        ):
            if canonical_json(old[key]) != canonical_json(new[key]):
                raise ProtectionError("provenance_error")
        changes = []
        for left, right in zip(_registry(old, prior_digest), _registry(new, replacement_digest), strict=True):
            if canonical_json(dict(left, source_digest=right["source_digest"])) != canonical_json(right):
                raise ProtectionError("provenance_error")
            if left["source_digest"] != right["source_digest"]:
                changes.append((left["engine"], left["source_digest"], right["source_digest"]))
        if not changes:
            raise ProtectionError("provenance_error")
        return tuple(changes)
    except (KeyError, TypeError, ValueError, AttributeError, OverflowError):
        raise ProtectionError("provenance_error") from None


def _record_revision(db, old, new, *, prior_digest, replacement_digest, authorization, clock):
    """Apply a reviewed pair inside the caller's locked immediate transaction.

    The maintenance owner must validate the stopped witness, both installations
    and the current store first. Only the owner can commit. The audit list
    denotes released holds, which are always empty for a source revision.
    """
    from .contract import recovery_authorization

    if not db.in_transaction or not recovery_authorization(authorization):
        raise ProtectionError("capability_refused")
    changes = compare_sources(old, new, prior_digest=prior_digest, replacement_digest=replacement_digest)
    if db.execute(
        "SELECT 1 FROM registry_amendments WHERE authorization=? UNION ALL "
        "SELECT 1 FROM recoveries WHERE authorization=?",
        (authorization, authorization),
    ).fetchone():
        raise ProtectionError("capability_refused")
    db.execute("SAVEPOINT source_revision")
    try:
        for engine, before, after in changes:
            if (
                db.execute(
                    "UPDATE engine_identities SET source_digest=? WHERE engine=? AND source_digest=?",
                    (after, engine, before),
                ).rowcount
                != 1
            ):
                raise ProtectionError("provenance_error")
        if (
            db.execute(
                "UPDATE contract_meta SET registry_digest=? WHERE singleton=1 AND registry_digest=?",
                (new["registry_digest"], old["registry_digest"]),
            ).rowcount
            != 1
        ):
            raise ProtectionError("provenance_error")
        row = db.execute(
            "INSERT INTO registry_amendments "
            "(authorization,old_registry_digest,new_registry_digest,engines_json,wall,mono,boot) "
            "VALUES (?,?,?,'[]',?,?,?)",
            (
                authorization,
                old["registry_digest"],
                new["registry_digest"],
                clock["wall"],
                clock["mono"],
                clock["boot"],
            ),
        )
        db.execute("RELEASE source_revision")
        return row.lastrowid
    except BaseException:
        if db.in_transaction:
            db.execute("ROLLBACK TO source_revision")
            db.execute("RELEASE source_revision")
        raise

# SPDX-License-Identifier: AGPL-3.0-or-later
"""Reviewed source comparison and transactional ledger revision."""

from .contract import ARTIFACT_FIELDS, ProtectionError, canonical_json, json_digest, validate_registry

REVIEWED = frozenset(
    (
        "70cee163a44e8605db16e1fc1c7b7fb7fe7fdbd675100e27f58abdf2d3fef03d",
        "05943269d830f6e3e23376dc79ecec58c884886aedbf75a2a69f2dba06935637",
    )
)


CHINASO_ROUTE = (
    ("05943269d830f6e3e23376dc79ecec58c884886aedbf75a2a69f2dba06935637",
     "a3c74f673a20630d1ab7ea1f62ff82d22fc20eef8f9259620fdb3d2ddf1f0cc1"),
    ("f3417f53ba154b0061afe75566f3204e1110509a19f6e33cc7efd3b6c77f5a5c",
     "590ff80598f65ed58165e8388e4b3f155d52f87031dc5fd65a5d77e2314aa8bb"),
)


# Only the forward transition adds identities. Preserve them on rollback so
# attempts, aliases and pauses remain attributable after an image query.
IMAGE_TARGET = (
    "053e89e6153a8615ed969d1a119194e13581ba497caec0147ef3dd5bd951485c",
    "12d71748c8ec61c62871375e484db1dd53631185c80800ea7fbafc9ca5632585",
)
WEB_TARGET = (
    "1c151ff4b03a5dd310932eb9a0dd4994143ba259ed4663f1b01e9ee554f37af6",
    "0489592dd964980269d6cec3c0b6a49a53fdd41ec120ebe02996cfc76d0f702d",
)
SO_TARGET = (
    "7b5a94baaa6fc6c9f80b649b218991761e6a006c618a5b832187fdc40925468d",
    "d6de78e53670114f505bbaccb5d03d491a32802b97c8b2f79481777b7cc02081",
)
GENERAL_TARGET = (
    "f4f113fb4bad95c58da58794e9ef3b8cca7eb832519b269c9f3df4d3ca05b5e4",
    "bc6461df76223df04232b4e7ee8d8d24818e95f20104bd44544dbacf4fd33d73",
)
NEWS_TARGET = (
    "ce1e5e8cadb413f98d2f404229b0cf0218a5b3a3309d3168b4358275b983a9b6",
    GENERAL_TARGET[1],
)
CHINASO_UTC_TARGET = (
    "b1044adafe0fa9e848bb717e29911c19e390917506b29ecd85926deb04ff1fbc",
    NEWS_TARGET[1],
)
FYND_TARGET = (
    "e15aa7095b8bc81e616d0f42a8684bf298378cfe323356384d9a6144eac35e52",
    "78e46780655777168bd362a4a79cfd3216426bba67413796a58c04a7ee038181",
)
SINA_TARGET = (
    "54eec8142f377d404d69e184a1a35d44234a3726a8077dcbb52f7c420a7f9f7b",
    "47d39e224c92784876cfe34d957c462246a1647c708b55703a9b3116774a3930",
)
KOZMONAVT_TARGET = (
    "9359e82369a256db92ca7d573644d16d4750dbd4107d3221362a9a457ab16d43",
    "347952fc2b165ed40718954c776a4c5fdfb158ff8d7180efba316a9c8351d8a3",
)
PHOTO_TARGET = (
    "93b7a41e24f83aafdabee08aa959cf0533c462eeddffb08dac294062a45a1436",
    "21cbed0c08e6944d8ea0b63f080112e47f55357e5259fa7b371dc0c4c545233a",
)
CHINASO_PARSER_TARGET = (
    "e7801f06002f791f6992b617fd51761753277474ff1cbff3b82668120aa2b79b",
    PHOTO_TARGET[1],
)
YACY_TARGET = (
    "ec99d34feb94875e6c40da1864ce662df1f9cdda072e6486f88743e6ac8dcd9e",
    "b70fa1fa70422a12e8631df3b8b0d9ccbac6b28da3c428e3f028db9d0d01f21c",
)
YACY_PRIOR_SUPPLY = (YACY_TARGET[0], PHOTO_TARGET[1])
SOGOU_IMAGES_TARGET = (
    "b488b89620293d993ec52cba288e845b074e2d8526629fa8ae7e39f191b10ce1",
    "2535a90e6be94a0a4f617731e6accba140c9d41cd74ef75583fcc5f4d9064095",
)
STARTPAGINA_TARGET = (
    "c61e0d958c2c9f5d742bdd239cec78e8217a2c9bb4fdebaa835222b2d52b0604",
    "ae9996c073e6e7b864d0add5fdcf8b4619f3cd05500c9d4a6445cfad575f21f6",
)
REVIEWED_ADDITIONS = {
    (SOGOU_IMAGES_TARGET, STARTPAGINA_TARGET): ("startpagina",),
    (YACY_PRIOR_SUPPLY, SOGOU_IMAGES_TARGET): ("sogou images",),
    (CHINASO_PARSER_TARGET, YACY_TARGET): ("yacy",),
    (KOZMONAVT_TARGET, PHOTO_TARGET): ("500px",),
    (SINA_TARGET, KOZMONAVT_TARGET): ("kozmonavt",),
    (FYND_TARGET, SINA_TARGET): ("sina",),
    (CHINASO_UTC_TARGET, FYND_TARGET): ("fynd",),
    (SO_TARGET, GENERAL_TARGET): ("grokipedia", "yahoo"),
    (WEB_TARGET, SO_TARGET): ("360search",),
    (IMAGE_TARGET, WEB_TARGET): (
        "google news", "keenable", "mwmbl", "naver news", "s1search", "seznam", "yahoo news",
    ),
    (CHINASO_ROUTE[1], IMAGE_TARGET): (
        "artic", "devicons", "findthatmeme", "flickr", "frinkiac", "iconify", "imgur",
        "naver images", "openclipart", "pinterest", "selfhst icons", "uxwing", "wikicommons.images",
    )
}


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
        pair = tuple((doc["registry_digest"], doc["config_digest"]) for doc in (old, new))
        route = pair in (CHINASO_ROUTE, CHINASO_ROUTE[::-1])
        news_revision = pair in (
            (PHOTO_TARGET, CHINASO_PARSER_TARGET), (CHINASO_PARSER_TARGET, PHOTO_TARGET),
            (GENERAL_TARGET, NEWS_TARGET), (NEWS_TARGET, GENERAL_TARGET),
            (NEWS_TARGET, CHINASO_UTC_TARGET), (CHINASO_UTC_TARGET, NEWS_TARGET),
        )
        if (not route and not news_revision and pair not in REVIEWED_ADDITIONS
                and {old["registry_digest"], new["registry_digest"]} != REVIEWED):
            raise ProtectionError("provenance_error")
        for key in (
            "schema",
            "mode",
            "root",
            "contract",
            "shared_gid",
            "allowed_uids",
            "python_digest",
            "python_executable",
        ):
            if canonical_json(old[key]) != canonical_json(new[key]):
                raise ProtectionError("provenance_error")
        if not route and pair not in REVIEWED_ADDITIONS and old["config_digest"] != new["config_digest"]:
            raise ProtectionError("provenance_error")
        old_rows = _registry(old, prior_digest)
        new_rows = _registry(new, replacement_digest)
        old_by_name = {row["engine"]: row for row in old_rows}
        new_by_name = {row["engine"]: row for row in new_rows}
        if not old_by_name.keys() <= new_by_name.keys():
            raise ProtectionError("provenance_error")
        additions = tuple(sorted(new_by_name.keys() - old_by_name.keys()))
        reviewed_additions = REVIEWED_ADDITIONS.get(pair)
        if (additions and reviewed_additions != additions
                or not additions and reviewed_additions is not None):
            raise ProtectionError("provenance_error")
        changes = []
        for name, left in old_by_name.items():
            right = new_by_name[name]
            if route:
                if left["engine"] == "chinaso news":
                    before, after = (left, right) if pair == CHINASO_ROUTE else (right, left)
                    if ("proxy_digest" in before["profile"] or before["domestic"] is not True
                            or before["module"] != "chinaso" or before["profile"]["live_hold"] is not False
                            or canonical_json(dict(before, profile=dict(before["profile"], proxy_digest=json_digest({}))))
                            != canonical_json(after)):
                        raise ProtectionError("provenance_error")
                    changes.append((left["engine"], left["source_digest"], right["source_digest"]))
                elif canonical_json(left) != canonical_json(right):
                    raise ProtectionError("provenance_error")
                continue
            if canonical_json(dict(left, source_digest=right["source_digest"])) != canonical_json(right):
                raise ProtectionError("provenance_error")
            if left["source_digest"] != right["source_digest"]:
                changes.append((name, left["source_digest"], right["source_digest"]))
        for name in additions:
            changes.append((name, None, new_by_name[name]["source_digest"]))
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
        new_rows = {row["engine"]: row for row in new["registry"]}
        for engine, before, after in changes:
            # Only the reviewed route profile changes. Keep source and holds intact.
            if before == after:
                profiles = [
                    canonical_json(next(row["profile"] for row in doc["registry"] if row["engine"] == engine))
                    for doc in (old, new)
                ]
                if db.execute(
                    "UPDATE engine_identities SET profile_json=? WHERE engine=? AND source_digest=? AND profile_json=?",
                    (profiles[1], engine, before, profiles[0]),
                ).rowcount != 1:
                    raise ProtectionError("provenance_error")
                continue
            if before is None:
                from .ledger import _insert_registry
                _insert_registry(db, [new_rows[engine]])
            elif db.execute(
                "UPDATE engine_identities SET source_digest=? WHERE engine=? AND source_digest=?",
                (after, engine, before),
            ).rowcount != 1:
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


def verify_installations(old, new, *, prior_digest, replacement_digest):
    """Check both reviewed installations on disk without executing the alternate package.

    The caller must still validate loaded modules in each deployment runtime.
    """
    import hashlib
    from pathlib import Path
    from .contract import _read_installed_file, canonical_path, load_json

    try:
        old, new = (load_json(canonical_json(doc)) for doc in (old, new))
        changes = compare_sources(old, new, prior_digest=prior_digest, replacement_digest=replacement_digest)
        roots = [canonical_path(doc["module_root"]) for doc in (old, new)]
        if roots[0].is_relative_to(roots[1]) or roots[1].is_relative_to(roots[0]):
            raise ProtectionError("provenance_error")
        for doc, base in zip((old, new), roots, strict=True):
            if doc["mode"] != "production" or not doc["wheels"] or not doc["distributions"]:
                raise ProtectionError("provenance_error")
            if (
                hashlib.sha256(canonical_path(doc["python_executable"]).read_bytes()).hexdigest()
                != doc["python_digest"]
            ):
                raise ProtectionError("provenance_error")
            for name in ("wag_protection/ledger.py", "wag_protection/contract.py", "wag_protection/__init__.py"):
                if name not in doc["files"]:
                    raise ProtectionError("provenance_error")
            for wheel, expected in doc["wheels"].items():
                if Path(wheel).name != wheel or doc["files"].get("review_wheels/" + wheel) != expected:
                    raise ProtectionError("provenance_error")
            for name, expected in doc["files"].items():
                relative = Path(name)
                if relative.is_absolute() or ".." in relative.parts or str(relative) != name:
                    raise ProtectionError("provenance_error")
                if hashlib.sha256(_read_installed_file(base / relative)).hexdigest() != expected:
                    raise ProtectionError("provenance_error")
        return changes
    except (KeyError, ValueError, TypeError, OSError, AttributeError, OverflowError):
        raise ProtectionError("provenance_error") from None

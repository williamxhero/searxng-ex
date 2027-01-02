# SPDX-License-Identifier: AGPL-3.0-or-later
# Preserve descriptive test IDs for targeted runs.
# pylint: disable=invalid-name
"""Check source review before maintenance."""

import copy
import hashlib
from pathlib import Path
import sqlite3
import sys
import tempfile
import unittest
from unittest.mock import patch

# Contract tests exercise the private transaction boundary.
# pylint: disable=protected-access
from wag_protection import ledger, source_revision
from wag_protection.contract import ARTIFACT_FIELDS, ProtectionError, json_digest
from wag_protection.source_revision import compare_sources
from tests.unit.test_registry_amendment import registry


def sample(digit):
    rows = registry()
    for row in rows:
        row["source_digest"] = digit * 64
    doc = {
        'schema': 'wag.protection-artifact.v2',
        'contract': 'wag.outbound.v2',
        'mode': 'synthetic',
        'root': '/tmp/fixture',
        'config_digest': 'a' * 64,
        'shared_gid': 988,
        'allowed_uids': [0, 999],
        'python_digest': 'b' * 64,
        'python_executable': '/usr/bin/python3.12',
        'fork_commit': digit * 40,
        'files': {'searx/engines/' + row['module'] + '.py': digit * 64 for row in rows},
        'distributions': {},
        'wheels': {},
        'registry': rows,
    }
    return refresh(doc)


def refresh(doc):
    doc["registry_digest"] = json_digest(doc["registry"])
    doc["artifact_digest"] = json_digest({k: doc[k] for k in ARTIFACT_FIELDS})
    return doc


def add_fixture_engine(doc, name="zzimage"):
    entry = {
        "engine": name,
        "domestic": False,
        "module": name,
        "capability": "online_one_send",
        "source_digest": "3" * 64,
        "profile": {"live_hold": False, "settings": {}},
        "aliases": [name],
    }
    doc["config_digest"] = "c" * 64
    doc["registry"].append(entry)
    doc["registry"].sort(key=lambda row: row["engine"])
    doc["files"]["searx/engines/" + name + ".py"] = entry["source_digest"]
    return refresh(doc)


def route_pair():
    old = sample("1")
    old["registry"][0].update(
        engine="chinaso news", module="chinaso", domestic=True, aliases=["chinaso news"], profile={"live_hold": False}
    )
    old["files"]["searx/engines/chinaso.py"] = old["files"].pop("searx/engines/bing.py")
    refresh(old)
    new = copy.deepcopy(old)
    new["config_digest"] = "e" * 64
    new["registry"][0]["profile"]["proxy_digest"] = json_digest({})
    refresh(new)
    return old, new


class SourceRevisionTest(unittest.TestCase):
    """Exercise review, source binding and policy invariance."""

    def setUp(self):
        self.old = sample("1")
        self.new = sample("2")

    def compare(self, old, new, reverse=False):
        with patch(
            "wag_protection.source_revision.REVIEWED", frozenset((old["registry_digest"], new["registry_digest"]))
        ):
            return compare_sources(
                old,
                new,
                prior_digest=json_digest(new if reverse else old),
                replacement_digest=json_digest(old if reverse else new),
            )

    def test_chinaso_parser_revision(self):
        old, _ = route_pair()
        new = copy.deepcopy(old)
        new["registry"][0]["source_digest"] = new["files"]["searx/engines/chinaso.py"] = "2" * 64
        refresh(new)

        def verify(before, after):
            return compare_sources(
                before, after, prior_digest=json_digest(before), replacement_digest=json_digest(after)
            )

        baseline = (old["registry_digest"], old["config_digest"])
        target = (new["registry_digest"], new["config_digest"])
        with (
            patch.object(source_revision, "PHOTO_TARGET", baseline),
            patch.object(source_revision, "CHINASO_PARSER_TARGET", target),
        ):
            self.assertEqual(verify(old, new), (("chinaso news", "1" * 64, "2" * 64),))
            self.assertEqual(verify(new, old), (("chinaso news", "2" * 64, "1" * 64),))
            with self.assertRaises(ProtectionError):
                verify(old, dict(new, config_digest="c" * 64))
            new["registry"][0]["profile"]["live_hold"] = True
            with self.assertRaises(ProtectionError):
                verify(old, refresh(new))

    def test_chinaso_pair_preserves(self):
        old, new = route_pair()

        def pins():
            return tuple((doc["registry_digest"], doc["config_digest"]) for doc in (old, new))

        def verify(before, after):
            return compare_sources(
                before, after, prior_digest=json_digest(before), replacement_digest=json_digest(after)
            )

        with patch.object(source_revision, "CHINASO_ROUTE", pins()):
            for before, after in ((old, new), (new, old)):
                self.assertEqual(verify(before, after), (("chinaso news", "1" * 64, "1" * 64),))
            with self.assertRaises(ProtectionError):
                verify(old, dict(new, config_digest=old["config_digest"]))
        for row, key, value in ((1, "live_hold", False), (0, "proxy_digest", "b" * 64), (0, "live_hold", True)):
            original = copy.deepcopy(new)
            new["registry"][row]["profile"][key] = value
            refresh(new)
            with patch.object(source_revision, "CHINASO_ROUTE", pins()), self.assertRaises(ProtectionError):
                verify(old, new)
            new = original

    def test_additional_web_engines_have_only_one_directional_transition(self):
        previous, target = source_revision.IMAGE_TARGET, source_revision.WEB_TARGET
        reviewed = source_revision.REVIEWED_ADDITIONS
        self.assertEqual(
            reviewed[previous, target],
            (
                "google news",
                "keenable",
                "mwmbl",
                "naver news",
                "s1search",
                "seznam",
                "yahoo news",
            ),
        )
        self.assertNotIn((target, previous), reviewed)
        self.assertNotIn((source_revision.CHINASO_ROUTE[1], target), reviewed)

    def test_domestic_search_has_one_forward_transition(self):
        target = source_revision.SO_TARGET
        reviewed = source_revision.REVIEWED_ADDITIONS
        self.assertEqual(reviewed[source_revision.WEB_TARGET, target], ("360search",))
        self.assertNotIn((target, source_revision.WEB_TARGET), reviewed)
        self.assertNotIn((source_revision.IMAGE_TARGET, target), reviewed)

    def test_yacy_only_extends_the_parser_registry(self):
        target = source_revision.YACY_TARGET
        reviewed = source_revision.REVIEWED_ADDITIONS
        self.assertEqual(
            {pair: names for pair, names in reviewed.items() if target in pair},
            {(source_revision.CHINASO_PARSER_TARGET, target): ("yacy",)},
        )

    def test_kozmonavt_extends_only_the_sina_registry(self):
        target = source_revision.KOZMONAVT_TARGET
        reviewed = source_revision.REVIEWED_ADDITIONS
        self.assertEqual(reviewed[source_revision.SINA_TARGET, target], ("kozmonavt",))
        self.assertNotIn((target, source_revision.SINA_TARGET), reviewed)
        self.assertNotIn((source_revision.FYND_TARGET, target), reviewed)

    def test_sina_extends_only_the_fynd_registry(self):
        target = source_revision.SINA_TARGET
        reviewed = source_revision.REVIEWED_ADDITIONS
        self.assertEqual(reviewed[source_revision.FYND_TARGET, target], ("sina",))
        self.assertNotIn((target, source_revision.FYND_TARGET), reviewed)
        self.assertNotIn((source_revision.CHINASO_UTC_TARGET, target), reviewed)

    def test_fynd_extends_only_the_utc_registry(self):
        target = source_revision.FYND_TARGET
        reviewed = source_revision.REVIEWED_ADDITIONS
        self.assertEqual(reviewed[source_revision.CHINASO_UTC_TARGET, target], ("fynd",))
        self.assertNotIn((target, source_revision.CHINASO_UTC_TARGET), reviewed)
        self.assertNotIn((source_revision.NEWS_TARGET, target), reviewed)

    def test_general_sources_only_extend_the_existing_registry(self):
        target = source_revision.GENERAL_TARGET
        reviewed = source_revision.REVIEWED_ADDITIONS
        self.assertEqual(reviewed[source_revision.SO_TARGET, target], ("grokipedia", "yahoo"))
        self.assertNotIn((target, source_revision.SO_TARGET), reviewed)
        self.assertNotIn((source_revision.WEB_TARGET, target), reviewed)

    def test_news_revision_requires_the_exact_config_in_both_directions(self):
        old = self.old
        new = copy.deepcopy(old)
        row = new["registry"][0]
        row["source_digest"] = "4" * 64
        new["files"]["searx/engines/" + row["module"] + ".py"] = row["source_digest"]
        refresh(new)
        with (
            patch.object(source_revision, "GENERAL_TARGET", (old["registry_digest"], old["config_digest"])),
            patch.object(source_revision, "NEWS_TARGET", (new["registry_digest"], new["config_digest"])),
        ):
            for left, right in ((old, new), (new, old)):
                changes = compare_sources(
                    left, right, prior_digest=json_digest(left), replacement_digest=json_digest(right)
                )
                self.assertEqual(len(changes), 1)
            old["config_digest"] = new["config_digest"] = "b" * 64
            refresh(old)
            refresh(new)
            with self.assertRaises(ProtectionError):
                compare_sources(old, new, prior_digest=json_digest(old), replacement_digest=json_digest(new))

    def test_chinaso_time_revision_preserves_settings_and_identities(self):
        target = source_revision.CHINASO_UTC_TARGET
        self.assertEqual(target[1], source_revision.NEWS_TARGET[1])
        self.assertNotEqual(target[0], source_revision.NEWS_TARGET[0])
        self.assertNotIn((source_revision.NEWS_TARGET, target), source_revision.REVIEWED_ADDITIONS)

    def test_unreviewed(self):
        with self.assertRaises(ProtectionError):
            compare_sources(
                self.old, self.new, prior_digest=json_digest(self.old), replacement_digest=json_digest(self.new)
            )

    def test_direction(self):
        forward = self.compare(self.old, self.new)
        self.assertEqual(len(forward), 2)
        self.assertEqual(self.compare(self.new, self.old), tuple((name, b, a) for name, a, b in forward))
        with self.assertRaises(ProtectionError):
            self.compare(self.old, self.new, True)

    def test_engine_addition_requires_an_exact_reviewed_registry_pair(self):
        target = add_fixture_engine(sample("1"))
        args = (self.old, target)
        pins = {"prior_digest": json_digest(self.old), "replacement_digest": json_digest(target)}
        pair = tuple((d["registry_digest"], d["config_digest"]) for d in (self.old, target))
        with self.assertRaises(ProtectionError):
            compare_sources(*args, **pins)
        with patch.object(source_revision, "REVIEWED_ADDITIONS", {pair: ("zzimage",)}):
            self.assertEqual(compare_sources(*args, **pins), (("zzimage", None, "3" * 64),))
            with self.assertRaises(ProtectionError):
                compare_sources(
                    target, self.old, prior_digest=json_digest(target), replacement_digest=json_digest(self.old)
                )
            drift = copy.deepcopy(target)
            drift["config_digest"] = self.old["config_digest"]
            refresh(drift)
            with self.assertRaises(ProtectionError):
                compare_sources(
                    self.old, drift, prior_digest=json_digest(self.old), replacement_digest=json_digest(drift)
                )
            changed = copy.deepcopy(args)
            for doc in changed:
                doc["config_digest"] = "e" * 64
                refresh(doc)
            with self.assertRaises(ProtectionError):
                compare_sources(
                    *changed, prior_digest=json_digest(changed[0]), replacement_digest=json_digest(changed[1])
                )

    def test_rehashed_changes(self):
        for change in (
            lambda d: d.update(shared_gid=999),
            lambda d: d.update(config_digest="e" * 64),
            lambda d: d.update(allowed_uids=[0]),
            lambda d: d.update(root="/tmp/other"),
            lambda d: d["registry"][1]["profile"].update(live_hold=False),
            lambda d: d["registry"][0].update(aliases=["bing", "extra"]),
            lambda d: d["files"].update({"searx/engines/bing.py": "f" * 64}),
        ):
            target = sample("2")
            change(target)
            with self.assertRaises(ProtectionError):
                self.compare(self.old, refresh(target))

    def test_stale_metadata(self):
        for key in ("files", "registry", "artifact_digest"):
            target = sample("2")
            target.pop(key)
            with self.assertRaises(ProtectionError):
                self.compare(self.old, target)


class RevisionTransactionTest(unittest.TestCase):
    """Check reversal and failure within an outer transaction."""

    def setUp(self):
        self.seed(sample("1"), sample("2"))

    def seed(self, old, new):
        self.database = sqlite3.connect(":memory:")
        self.addCleanup(self.database.close)
        self.database.row_factory = sqlite3.Row
        self.database.executescript(ledger.SCHEMA)
        self.old, self.new = old, new
        ledger._insert_registry(self.database, self.old["registry"])
        self.database.execute(
            "INSERT INTO contract_meta VALUES (1,2,?,10,11,'fixture')", (self.old["registry_digest"],)
        )
        self.database.execute("INSERT INTO pauses VALUES ('quark',3,999)")
        self.database.execute("INSERT INTO poison VALUES ('clock_error')")
        self.database.commit()
        self.database.execute("BEGIN IMMEDIATE")

    def apply_pair(self, old, new, label):

        with patch.object(source_revision, "REVIEWED", frozenset((old["registry_digest"], new["registry_digest"]))):
            return source_revision._record_revision(
                self.database,
                old,
                new,
                prior_digest=json_digest(old),
                replacement_digest=json_digest(new),
                authorization=label,
                clock={'wall': 10, 'mono': 11, 'boot': 'fixture'},
            )

    def test_chinaso_ledger_round_trip(self):
        self.seed(*route_pair())
        pins = tuple((doc["registry_digest"], doc["config_digest"]) for doc in (self.old, self.new))
        with patch.object(source_revision, "CHINASO_ROUTE", pins):
            for before, after, label in ((self.old, self.new, "direct"), (self.new, self.old, "rollback")):
                self.apply_pair(before, after, label)
                row = self.database.execute(
                    "SELECT source_digest, profile_json FROM engine_identities WHERE engine='chinaso news'"
                ).fetchone()
                self.assertEqual(row[0], "1" * 64)
                self.assertEqual(row[1], source_revision.canonical_json(after["registry"][0]["profile"]))
                self.assertEqual(tuple(self.database.execute("SELECT * FROM pauses").fetchone()), ("quark", 3, 999))
                self.assertEqual(self.database.execute("SELECT reason FROM poison").fetchone()[0], "clock_error")

    def test_reverse_and_replay(self):
        self.assertEqual(self.apply_pair(self.old, self.new, "forward"), 1)
        with self.assertRaises(ProtectionError):
            self.apply_pair(self.new, self.old, "forward")
        self.assertEqual(self.apply_pair(self.new, self.old, "reverse"), 2)
        self.assertTrue(self.database.in_transaction)
        self.assertEqual(
            self.database.execute("SELECT registry_digest FROM contract_meta").fetchone()[0],
            self.old["registry_digest"],
        )
        self.assertEqual(
            [row[0] for row in self.database.execute("SELECT source_digest FROM engine_identities")], ["1" * 64] * 2
        )
        self.assertEqual(
            [row[0] for row in self.database.execute("SELECT engines_json FROM registry_amendments")], ["[]", "[]"]
        )
        self.assertEqual(tuple(self.database.execute("SELECT * FROM pauses").fetchone()), ("quark", 3, 999))
        self.assertEqual(self.database.execute("SELECT reason FROM poison").fetchone()[0], "clock_error")

    def test_reviewed_addition_is_inserted_atomically_with_aliases(self):
        target = add_fixture_engine(sample("1"))
        pair = tuple((d["registry_digest"], d["config_digest"]) for d in (self.old, target))
        with patch.object(source_revision, "REVIEWED_ADDITIONS", {pair: ("zzimage",)}):
            source_revision._record_revision(
                self.database,
                self.old,
                target,
                prior_digest=json_digest(self.old),
                replacement_digest=json_digest(target),
                authorization="add-image",
                clock={"wall": 10, "mono": 11, "boot": "fixture"},
            )
        self.assertEqual(
            tuple(
                self.database.execute(
                    "SELECT engine,source_digest FROM engine_identities WHERE engine='zzimage'"
                ).fetchone()
            ),
            ("zzimage", "3" * 64),
        )
        self.assertEqual(
            self.database.execute("SELECT engine FROM aliases WHERE alias='zzimage'").fetchone()[0], "zzimage"
        )
        self.assertEqual(
            self.database.execute("SELECT registry_digest FROM contract_meta").fetchone()[0],
            target["registry_digest"],
        )

    def test_audit_failure_rollback(self):
        self.database.execute(
            "CREATE TEMP TRIGGER interrupt BEFORE INSERT ON registry_amendments "
            "BEGIN SELECT RAISE(ABORT,'interrupted'); END"
        )
        before = list(self.database.iterdump())
        with self.assertRaisesRegex(sqlite3.IntegrityError, "interrupted"):
            self.apply_pair(self.old, self.new, "forward")
        self.assertTrue(self.database.in_transaction)
        self.assertEqual(list(self.database.iterdump()), before)

    def test_reviewed_addition_rolls_back_when_audit_write_fails(self):
        target = add_fixture_engine(sample("1"))
        pair = tuple((d["registry_digest"], d["config_digest"]) for d in (self.old, target))
        self.database.execute(
            "CREATE TEMP TRIGGER interrupt BEFORE INSERT ON registry_amendments "
            "BEGIN SELECT RAISE(ABORT,'interrupted'); END"
        )
        before = list(self.database.iterdump())
        with patch.object(source_revision, "REVIEWED_ADDITIONS", {pair: ("zzimage",)}):
            with self.assertRaisesRegex(sqlite3.IntegrityError, "interrupted"):
                source_revision._record_revision(
                    self.database,
                    self.old,
                    target,
                    prior_digest=json_digest(self.old),
                    replacement_digest=json_digest(target),
                    authorization="add-image-failed",
                    clock={"wall": 10, "mono": 11, "boot": "fixture"},
                )
        self.assertTrue(self.database.in_transaction)
        self.assertEqual(list(self.database.iterdump()), before)

    def test_last_source_rollback(self):
        self.database.execute("UPDATE engine_identities SET source_digest=? WHERE engine='quark'", ("f" * 64,))
        before = list(self.database.iterdump())
        with self.assertRaises(ProtectionError):
            self.apply_pair(self.old, self.new, "forward")
        self.assertEqual(list(self.database.iterdump()), before)

    def test_needs_outer_transaction(self):
        self.database.rollback()
        with self.assertRaises(ProtectionError):
            self.apply_pair(self.old, self.new, "forward")


class InstallationPairTest(unittest.TestCase):
    """Use real files in separate temporary package directories."""

    def test_both_installations(self):
        with tempfile.TemporaryDirectory() as parent:
            docs = []
            for digit in ("1", "2"):
                base = Path(parent) / digit
                doc = sample(digit)
                python = Path(sys.executable).resolve()
                doc.update(
                    module_root=str(base),
                    mode="production",
                    python_executable=str(python),
                    python_digest=hashlib.sha256(python.read_bytes()).hexdigest(),
                    distributions={"demo": "1"},
                )
                for name in [
                    *doc["files"],
                    "wag_protection/ledger.py",
                    "wag_protection/contract.py",
                    "wag_protection/__init__.py",
                    "review_wheels/demo.whl",
                ]:
                    path = base / name
                    path.parent.mkdir(parents=True, exist_ok=True)
                    path.write_bytes((name + digit).encode())
                    doc["files"][name] = hashlib.sha256(path.read_bytes()).hexdigest()
                for row in doc["registry"]:
                    row["source_digest"] = doc["files"]["searx/engines/" + row["module"] + ".py"]
                doc["wheels"] = {"demo.whl": doc["files"]["review_wheels/demo.whl"]}
                docs.append(refresh(doc))
            with patch.object(source_revision, "REVIEWED", frozenset(doc["registry_digest"] for doc in docs)):

                def verify():
                    return source_revision.verify_installations(
                        docs[0], docs[1], prior_digest=json_digest(docs[0]), replacement_digest=json_digest(docs[1])
                    )

                self.assertEqual(len(verify()), 2)
                for doc in docs:
                    for name in ("wag_protection/ledger.py", "review_wheels/demo.whl"):
                        path = Path(doc["module_root"]) / name
                        original = path.read_bytes()
                        path.write_bytes(b"changed")
                        with self.assertRaises(ProtectionError):
                            verify()
                        path.write_bytes(original)
                self.assertEqual(len(verify()), 2)

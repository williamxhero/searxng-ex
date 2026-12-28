# SPDX-License-Identifier: AGPL-3.0-or-later
# Match repository test conventions for focused contract coverage.
# pylint: disable=missing-module-docstring,missing-class-docstring,invalid-name
# pylint: disable=import-outside-toplevel,reimported,protected-access,too-many-locals

import copy
import os
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

from wag_protection import initialize_fixture
from wag_protection.contract import ProtectionError, json_digest
from wag_protection.ledger import _validate_registry_amendment


def registry():
    return [
        {
            "engine": "bing",
            "domestic": False,
            "module": "bing",
            "capability": "online_one_send",
            "source_digest": "a" * 64,
            "profile": {"live_hold": True},
            "aliases": ["bing"],
        },
        {
            "engine": "quark",
            "domestic": True,
            "module": "quark",
            "capability": "online_one_send",
            "source_digest": "b" * 64,
            "profile": {"live_hold": True},
            "aliases": ["quark"],
        },
    ]


class RegistryAmendmentContractTest(unittest.TestCase):
    def test_allows_only_explicit_non_quark_hold_release(self):
        old = registry()
        new = copy.deepcopy(old)
        new[0]["profile"]["live_hold"] = False
        prior, replacement, engines = _validate_registry_amendment(old, new, ("bing",))
        self.assertEqual(engines, ("bing",))
        self.assertEqual(json_digest(prior), json_digest(old))
        self.assertEqual(json_digest(replacement), json_digest(new))

    def test_rejects_quark_and_identity_changes(self):
        old = registry()
        for name, mutate in (
            ("quark", lambda item: item["profile"].update(live_hold=False)),
            ("source", lambda item: item.update(source_digest="c" * 64)),
            ("unselected", lambda item: item["profile"].update(live_hold=False)),
        ):
            with self.subTest(name=name):
                new = copy.deepcopy(old)
                mutate(new[1] if name in ("quark", "unselected") else new[0])
                engines = ("quark",) if name == "quark" else (("bing",) if name == "unselected" else ("bing",))
                with self.assertRaises(ProtectionError):
                    _validate_registry_amendment(old, new, engines)

    def test_fixture_schema_contains_append_only_audit_table(self):
        with tempfile.TemporaryDirectory(dir=os.environ.get("TMPDIR")) as parent:
            root = Path(parent) / "ledger"
            initialize_fixture(
                root,
                registry=registry(),
                clock=lambda: {"wall": 1.0, "mono": 2.0, "boot": "boot"},
            )
            with __import__("sqlite3").connect(root / "ledger.sqlite") as db:
                self.assertEqual(db.execute("PRAGMA user_version").fetchone()[0], 2)
                self.assertIsNotNone(
                    db.execute("SELECT name FROM sqlite_master WHERE name='registry_amendments'").fetchone()
                )

    def test_migrates_existing_v2_ledger_before_amendment(self):
        from wag_protection import migrate_legacy
        from tests.unit.test_wag_protection import (
            fixture_manifest,
            registry as real_registry,
        )

        engines = real_registry()
        with tempfile.TemporaryDirectory(dir=os.environ.get("TMPDIR")) as parent:
            root = Path(parent) / "ledger"
            boot = Path("/proc/sys/kernel/random/boot_id").read_text(encoding="ascii").strip()
            initialize_fixture(
                root,
                registry=engines,
                clock=lambda: {"wall": 1.0, "mono": 2.0, "boot": boot},
            )
            manifest = fixture_manifest(root, engines)
            with __import__("sqlite3").connect(root / "ledger.sqlite") as db:
                db.execute("DROP TABLE registry_amendments")
            result = migrate_legacy(root, manifest=manifest, authorization="schema-upgrade")
            self.assertFalse(hasattr(result, "reason"), repr(result))
            with __import__("sqlite3").connect(root / "ledger.sqlite") as db:
                self.assertIsNotNone(
                    db.execute("SELECT name FROM sqlite_master WHERE name='registry_amendments'").fetchone()
                )

    def test_sealed_session_refuses_changed_audit_history(self):
        self._exercise_amendment(change_history=True)

    def test_production_session_amends_atomically_and_replays_refuse(self):
        self._exercise_amendment(change_history=False)

    def test_source_witness_is_isolated_from_recovery_and_hold_release(self):
        self._exercise_amendment(change_history=False, source=True)

    def _exercise_amendment(self, *, change_history, source=False):
        from wag_protection import ledger
        from tests.unit.test_wag_protection import (
            fixture_manifest,
            registry as real_registry,
        )

        old = real_registry()
        for item in old:
            item["profile"]["live_hold"] = True
        new = copy.deepcopy(old)
        new[0]["profile"]["live_hold"] = False
        with tempfile.TemporaryDirectory(dir=os.environ.get("TMPDIR")) as parent:
            root = Path(parent) / "ledger"
            boot = Path("/proc/sys/kernel/random/boot_id").read_text(encoding="ascii").strip()
            initialize_fixture(
                root,
                registry=old,
                clock=lambda: {"wall": 10.0, "mono": 20.0, "boot": boot},
            )
            new_manifest = fixture_manifest(root, new)
            new_manifest["mode"] = "production"
            units = ledger.PRODUCTION_SENDER_UNITS
            snapshot = [
                {
                    "unit": unit,
                    "load": "masked",
                    "active": "inactive",
                    "sub": "dead",
                    "pid": 0,
                    "cgroup": "",
                    "masked": True,
                }
                for unit in units
            ]
            with (
                patch.object(ledger, "PRODUCTION_ROOT", root),
                patch("wag_protection.contract.PRODUCTION_ROOT", root),
                patch.object(ledger, "validate_manifest", return_value=new_manifest),
                patch.object(ledger.os, "geteuid", return_value=0),
                patch.object(ledger, "_read_systemd_unit_inventory", return_value=units),
                patch.object(
                    ledger,
                    "_read_systemd_unit_snapshot",
                    side_effect=lambda unit: next(item for item in snapshot if item["unit"] == unit),
                ),
                patch.object(ledger, "_systemd_processes", return_value=()),
                patch.object(ledger, "_systemd_process", return_value=None),
                patch.object(
                    ledger,
                    "_clock",
                    return_value={"wall": 10.0, "mono": 20.0, "boot": boot},
                ),
            ):
                if source:
                    self._check_source(root, old, snapshot, boot)
                    return
                self._check_hold(root, old, new_manifest, change_history, boot)

    def _check_hold(self, root, old, new_manifest, change_history, boot):
        from wag_protection import amend_registry, begin_production_maintenance, Refusal

        session = begin_production_maintenance(
            root,
            manifest=new_manifest,
            prior_registry=old,
            amendment_engines=("bing",),
            authorization="registry:test",
            decision="registry_amendment",
        )
        self.assertNotIsInstance(session, Refusal)
        proof = session.seal()
        from wag_protection import ledger as amend_ledger

        amend_ledger._validate_registry_amendment(
            session._store.manifest["registry"],
            proof.approved_manifest["registry"],
            session._amendment_engines,
        )
        if change_history:
            with __import__("sqlite3").connect(root / "ledger.sqlite") as db:
                db.execute(
                    "INSERT INTO registry_amendments VALUES (1, ?, ?, ?, ?, ?, ?, ?)",
                    (
                        "previous",
                        "a" * 64,
                        json_digest(old),
                        '["bing"]',
                        9.0,
                        19.0,
                        boot,
                    ),
                )
            refused = amend_registry(root, authorization="registry:test", proof=proof)
            self.assertEqual(refused.reason, "evidence_unknown")
            with __import__("sqlite3").connect(root / "ledger.sqlite") as db:
                self.assertEqual(
                    db.execute("SELECT registry_digest FROM contract_meta").fetchone()[0],
                    json_digest(old),
                )
                self.assertEqual(
                    db.execute("SELECT authorization FROM registry_amendments").fetchall(),
                    [("previous",)],
                )
            session.close()
            return
        result = amend_registry(root, authorization="registry:test", proof=proof)
        if isinstance(result, Refusal):
            self.fail(result.reason)
        self.assertEqual(result.engines, ("bing",))
        replay = amend_registry(root, authorization="registry:test", proof=proof)
        self.assertEqual(replay.reason, "capability_refused")
        with __import__("sqlite3").connect(root / "ledger.sqlite") as db:
            self.assertEqual(
                db.execute("SELECT registry_digest FROM contract_meta").fetchone()[0],
                json_digest(new_manifest["registry"]),
            )
            self.assertEqual(
                db.execute("SELECT COUNT(*) FROM registry_amendments").fetchone()[0],
                1,
            )
            self.assertIn(
                '"live_hold":false',
                db.execute("SELECT profile_json FROM engine_identities WHERE engine='bing'").fetchone()[0],
            )
        session.close()

    def _check_source(self, root, old, snapshot, boot):
        from wag_protection import begin_production_maintenance, Refusal, ledger
        from tests.unit.test_wag_protection import fixture_manifest

        from wag_protection import source_revision

        prior = fixture_manifest(root, old)
        prior["mode"] = "production"
        target = copy.deepcopy(prior)
        target["registry"][0]["source_digest"] = "f" * 64
        target["files"]["searx/engines/bing.py"] = "f" * 64
        target["registry_digest"] = json_digest(target["registry"])
        target["artifact_digest"] = json_digest({key: target[key] for key in source_revision.ARTIFACT_FIELDS})
        pins = (json_digest(prior), json_digest(target))
        with (
            patch.object(ledger, "validate_manifest", return_value=target),
            patch.object(
                source_revision,
                "REVIEWED",
                frozenset((prior["registry_digest"], target["registry_digest"])),
            ),
        ):
            denied = begin_production_maintenance(
                root, manifest=target, authorization="source:test", decision="source_revision"
            )
            self.assertEqual(denied.reason, "capability_refused")
            session = ledger.begin_source_revision(
                root,
                manifest=target,
                authorization="source:test",
                prior=prior,
                target=target,
                prior_digest=pins[0],
                replacement_digest=pins[1],
            )
            self.assertNotIsInstance(session, Refusal)
            target["registry"].clear()
            with self.assertRaises(ProtectionError):
                session.seal(clear_poison=(object(),))
            proof = session.seal()
            self.assertEqual(proof.capability.decision, "source_revision")

            self._verify_sealed(root, snapshot, boot, session, proof, expected_count=len(old))

    def _verify_sealed(self, root, snapshot, boot, session, proof, *, expected_count):
        from wag_protection import amend_registry, ledger

        def witness(auth="source:test", db=None):
            return ledger._recovery_witness(root, auth, "source_revision", proof, db=db)

        self.assertIs(witness()[0], session)
        with self.assertRaises(ProtectionError) as denied_auth:
            witness("source:other")
        self.assertEqual(denied_auth.exception.reason, "capability_refused")
        with patch.dict(snapshot[0], active="active", sub="running", masked=False, pid=321):
            with self.assertRaises(ProtectionError) as restarted:
                witness()
            self.assertEqual(restarted.exception.reason, "evidence_unknown")
        with patch.object(ledger, "_clock", return_value={"wall": 310.0, "mono": 320.0, "boot": boot}):
            with self.assertRaises(ProtectionError) as expired:
                witness()
            self.assertEqual(expired.exception.reason, "evidence_unknown")
        with session._store._locked() as db:
            db.execute("BEGIN IMMEDIATE")
            self.assertIs(witness(db=db)[0], session)
            db.execute("INSERT INTO poison VALUES ('clock_error')")
            with self.assertRaises(ProtectionError) as changed:
                witness(db=db)
            self.assertEqual(changed.exception.reason, "evidence_unknown")
            db.rollback()
        self.assertIs(witness()[0], session)

        self.assertEqual(len(proof.approved_manifest["registry"]), expected_count)
        self.assertEqual(amend_registry(root, authorization="source:test", proof=proof).reason, "capability_refused")
        self.assertEqual(
            ledger.recover(root, authorization="source:test", decision="source_revision", proof=proof).reason,
            "capability_refused",
        )
        with self.assertRaises(ProtectionError):
            session.seal()
        self._exercise_commit(session, proof, root)
        session.close()
        with self.assertRaises(ProtectionError) as closed:
            witness()
        self.assertEqual(closed.exception.reason, "capability_refused")

    def _exercise_commit(self, session, proof, root):
        from wag_protection import ledger, source_revision
        from wag_protection.contract import load_json

        prior, target, old_pin, new_pin = session._revision
        old, new = load_json(prior), load_json(target)

        def commit():
            return ledger.commit_source_revision(
                root, authorization="source:test", proof=proof, prior_digest=old_pin, replacement_digest=new_pin
            )

        with patch.object(ledger, "validate_manifest", return_value=new):
            with patch.object(source_revision, "verify_installations", side_effect=ProtectionError("provenance_error")):
                self.assertEqual(commit().reason, "provenance_error")
            with session._store._locked(readonly=True) as db:
                self.assertEqual(ledger._recovery_snapshot(db), session._snapshot)
            changes = source_revision.compare_sources(old, new, prior_digest=old_pin, replacement_digest=new_pin)
            with patch.object(source_revision, "verify_installations", return_value=changes):
                result = commit()
                self.assertIsInstance(result, ledger.RegistryAmendmentResult, repr(result))
                self.assertEqual(commit().reason, "capability_refused")
            with ledger.Store(root, new, "production")._locked(readonly=True) as db:
                self.assertEqual(
                    db.execute("SELECT registry_digest FROM contract_meta").fetchone()[0], new["registry_digest"]
                )
                self.assertEqual(db.execute("SELECT COUNT(*) FROM registry_amendments").fetchone()[0], 1)


if __name__ == "__main__":
    unittest.main()

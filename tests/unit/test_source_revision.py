# SPDX-License-Identifier: AGPL-3.0-or-later
"""Check source review before maintenance."""

import unittest
from unittest.mock import patch

from wag_protection.contract import ARTIFACT_FIELDS, ProtectionError, json_digest
from wag_protection.source_revision import compare_sources
from tests.unit.test_registry_amendment import registry


def sample(digit):
    rows = registry()
    for row in rows:
        row["source_digest"] = digit * 64
    doc = dict(
        schema="wag.protection-artifact.v2",
        contract="wag.outbound.v2",
        mode="synthetic",
        root="/tmp/fixture",
        config_digest="a" * 64,
        shared_gid=988,
        allowed_uids=[0, 999],
        python_digest="b" * 64,
        python_executable="/usr/bin/python3.12",
        fork_commit=digit * 40,
        files={"searx/engines/" + row["module"] + ".py": digit * 64 for row in rows},
        distributions={},
        wheels={},
        registry=rows,
    )
    return refresh(doc)


def refresh(doc):
    doc["registry_digest"] = json_digest(doc["registry"])
    doc["artifact_digest"] = json_digest({k: doc[k] for k in ARTIFACT_FIELDS})
    return doc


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

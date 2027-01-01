# SPDX-License-Identifier: AGPL-3.0-or-later
"""Test the fixed photo query and result selection without network traffic."""

import unittest

from searx.engines import photo500px
from searx.network.protected import GuardedResponse
from wag_protection import source_revision


class TestPhotos(unittest.TestCase):
    """Check the protected adapter and registry pair."""

    def test_forward_only(self):
        pairs = source_revision.REVIEWED_ADDITIONS
        target = source_revision.PHOTO_TARGET
        self.assertEqual(
            [(a, v) for (a, b), v in pairs.items() if b == target], [(source_revision.KOZMONAVT_TARGET, ("500px",))]
        )
        self.assertNotIn((target, source_revision.KOZMONAVT_TARGET), pairs)

    def test_keyword_is_data(self):
        params = {}
        photo500px.request('x" & y', params)
        self.assertEqual(params["method"], "POST")
        self.assertEqual(params["url"], "https://api-neo.500px.com/graphql")
        self.assertEqual(params["json"]["variables"], {"keyword": 'x" & y'})
        self.assertNotIn('x" & y', params["json"]["query"])
        self.assertIn("excludeNsfw: true", params["json"]["query"])

    def test_selection(self):
        base = "https://cdn-resize-prod-com.500px.cloud/photo/12/0.jpg?s="
        urls = {"size_4k": None, "size_2048": base + "4", "size_600": base + "1"}
        good = {"urls": urls, "id": "abc_23", "isNsfw": False}
        nodes = [
            good,
            dict(good, id="../"),
            dict(good, isNsfw=True),
            dict(good, isNsfw=None),
            dict(good, urls=dict(urls, size_600="https://example.org/")),
            dict(good, urls=dict(urls, size_2048=base + "1")),
        ]
        data = {"searchResource": {"edges": [{"node": n} for n in nodes]}}
        rows = photo500px.response(GuardedResponse(200, json={"data": data}))
        self.assertEqual(len(rows), 1)
        self.assertEqual(rows[0]["url"], "https://500px.com/photo/abc_23")
        self.assertEqual(rows[0]["img_src"], base + "4")
        self.assertEqual(rows[0]["thumbnail_src"], base + "1")
        with self.assertRaises(ValueError):
            photo500px.response(GuardedResponse(200, json={"errors": [{}], "data": data}))

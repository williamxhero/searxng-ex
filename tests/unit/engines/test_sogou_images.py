# SPDX-License-Identifier: AGPL-3.0-or-later
"""Offline checks for Sogou image state and publisher attribution."""

import json
import unittest
from types import SimpleNamespace

from searx.engines import sogou_images
from searx.network.protected import _engine_route_digest
from wag_protection import source_revision as revisions
from wag_protection.contract import json_digest


def parse(items, suffix="</script>"):
    state = json.dumps({"searchList": {"searchList": items}})
    return sogou_images.response(SimpleNamespace(text="<script>window.__INITIAL_STATE__ = " + state + suffix))


class TestSogouImages(unittest.TestCase):
    """Cover current and legacy image cards."""

    def test_current(self):
        params = sogou_images.request("a & b", {"pageno": 2})
        self.assertEqual(params["url"], "https://pic.sogou.com/pics?query=a+%26+b&start=48")
        item = {'url': 'https://example.org/page', 'oriPicUrl': 'https://example.org/a.jpg', 'title': 'A }; B'}
        item.update(thumbUrl="https://example.org/s.jpg", link="https://example.org/other")
        rows = parse([None, {}, item])
        self.assertEqual(len(rows), 1)
        row = rows[0]
        self.assertEqual(
            (row["url"], row["img_src"], row["thumbnail_src"]), (item["url"], item["oriPicUrl"], item["thumbUrl"])
        )
        self.assertEqual(row["title"], "A }; B")

    def test_legacy(self):
        item = {'url': 'https://example.org/page', 'picUrl': 'https://example.org/b.jpg', 'oriPicUrl': 'data:,'}
        rows = parse([item], ";</script>")
        self.assertEqual(len(rows), 1)
        row = rows[0]
        self.assertEqual(row["img_src"], item["picUrl"])
        self.assertEqual(row["thumbnail_src"], item["picUrl"])

    def test_invalid(self):
        self.assertEqual(parse([]), [])
        self.assertEqual(parse([{'url': 'https://example.org/page', 'thumbUrl': 'https://example.org/t'}]), [])
        with self.assertRaises(ValueError):
            parse({})
        with self.assertRaises(ValueError):
            sogou_images.response(SimpleNamespace(text="<html></html>"))

    def test_route_is_specific(self):

        route = {'name': 'sogou images', 'engine': 'sogou_images', 'proxies': {}}
        self.assertEqual(_engine_route_digest(route), json_digest({}))
        for key in ("engine", "name"):
            with self.assertRaises(ValueError):
                _engine_route_digest(dict(route, **{key: "other"}))
        pair = (revisions.YACY_PRIOR_SUPPLY, revisions.SOGOU_IMAGES_TARGET)
        self.assertEqual(revisions.REVIEWED_ADDITIONS[pair], ("sogou images",))
        self.assertNotIn(pair[::-1], revisions.REVIEWED_ADDITIONS)

# SPDX-License-Identifier: AGPL-3.0-or-later
# Preserve descriptive test IDs for targeted runs.
# pylint: disable=invalid-name
"""Offline Sina news fixtures."""

from datetime import datetime, timezone
from unittest import TestCase
from urllib.parse import parse_qs, urlsplit

from searx.engines import sina
from searx.exceptions import SearxEngineAPIException
from searx.network.protected import GuardedResponse


class SinaTests(TestCase):
    """Check article metadata and upstream errors."""

    def test_search_modes(self):
        for window, value in [(None, None), ("day", "d"), ("week", "w"), ("month", "m"), ("year", "y")]:
            params = sina.request("新闻 + AI", {"pageno": 2, "time_range": window})
            url = urlsplit(params["url"])
            self.assertEqual((url.scheme, url.netloc, url.path), ("https", "search.sina.com.cn", "/api/search"))
            args = parse_qs(url.query)
            self.assertEqual(args["q"], ["新闻 + AI"])
            self.assertEqual(args["page"], ["2"])
            self.assertEqual(args["from"], ["advanced_search" if window else "search_result"])
            self.assertEqual(args.get("time"), [value] if window else None)

    def test_dates_and_links(self):
        row = {
            "title": "<font>新闻</font>",
            "url": "https://example.org/item",
            "intro": "<b>Text</b>",
            "thumb": "https://example.org/image.jpg",
            "ctime": 1798715516,
            "time": "2026-12-31 19:11:56",
        }

        def parse(**changes):
            data = {"list": [None, dict(row, url="javascript:alert(1)"), dict(row, **changes)]}
            return sina.response(GuardedResponse(200, json={"code": 0, "data": data}))

        items = parse()
        self.assertEqual(len(items), 1)
        item = items[0]
        self.assertEqual(item["publishedDate"], datetime(2026, 12, 31, 11, 11, 56, tzinfo=timezone.utc))
        self.assertEqual((item["title"], item["content"], item["thumbnail"]), ("新闻", "Text", row["thumb"]))
        recent = parse(time="7小时前", dataTime="7小时前")[0]
        self.assertEqual(recent["publishedDate"], item["publishedDate"])
        self.assertNotIn("publishedDate", parse(time="刚刚", ctime=None)[0])
        self.assertNotIn("publishedDate", parse(time="7小时前", dataTime="2026-12-31 10:00:00")[0])
        for invalid in (None, 0, -1, True, "1798715516", 1798715516000):
            self.assertNotIn("publishedDate", parse(ctime=invalid)[0])
        self.assertNotIn("publishedDate", parse(dataTime="2026-12-30 19:11:56")[0])
        self.assertNotIn("thumbnail", parse(thumb="data:text/html,example")[0])
        self.assertEqual(parse(url="https://example:password@example.org"), [])

    def test_api_errors_are_not_empty_searches(self):
        for data in [{}, {"code": 2}, {"code": False, "data": {"list": []}}, {"code": 0, "data": {}}]:
            with self.assertRaises(SearxEngineAPIException):
                sina.response(GuardedResponse(200, json=data))
        self.assertEqual(sina.response(GuardedResponse(200, json={"code": 0, "data": {"list": []}})), [])

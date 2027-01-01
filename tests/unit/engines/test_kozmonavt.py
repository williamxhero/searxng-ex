# SPDX-License-Identifier: AGPL-3.0-or-later
"""Check directory titles and per-card fallback against the shipped selectors."""

import unittest
from pathlib import Path

import yaml

import searx
from searx.engines import load_engine
from searx.network.protected import GuardedResponse


class TestKozmonavt(unittest.TestCase):
    """Verify site titles and hostname fallback."""

    def test_titles(self):
        settings = yaml.safe_load(Path(searx.__file__).with_name("settings.yml").read_bytes())
        cfg = next(row for row in settings['engines'] if row['name'] == 'kozmonavt')
        engine = load_engine(dict(cfg, disabled=False, inactive=False))
        response = GuardedResponse(
            200,
            text="""
            <div class="list">
              <section><div class="host"><a href="/v?q=www.pku.edu.cn">www.pku.edu.cn</a></div>
                <div class="snip">Text</div><div class="info"><div class="title"><em>北京</em>大学</div></div>
              </section>
              <section><a href="/v?q=example.org">example.org</a><div class="snip">Second</div>
                <div class="title"> </div></section>
              <section><a href="/v?q=example.net">example.net</a><div class="snip">Third</div></section>
            </div>""",
        )
        rows = engine.response(response)
        self.assertEqual([row['title'] for row in rows], ['北京大学', 'example.org', 'example.net'])
        self.assertEqual(rows[0]['url'], 'https://www.pku.edu.cn/')
        self.assertEqual(rows[0]['content'], 'Text')

    def test_fixed_request_and_links(self):
        settings = yaml.safe_load(Path(searx.__file__).with_name("settings.yml").read_bytes())
        cfg = next(row for row in settings["engines"] if row["name"] == "kozmonavt")
        self.assertTrue(cfg["inactive"] and cfg["disabled"])
        engine = load_engine(dict(cfg, disabled=False, inactive=False))
        params = {"method": "GET", "headers": {}, "cookies": {}}
        engine.request("a & b", params)
        self.assertEqual(
            params, {"method": "GET", "headers": {}, "cookies": {}, "url": "https://kozmonavt.su/s?q=a+%26+b"}
        )
        cards = "".join(
            f'<section><a href="/v?q={value}">Site</a></section>'
            for value in (
                "",
                "example.org&amp;q=other.org",
                "bad%40example.org",
                "[",
                "bad%0Asite.org",
                "https://example.org",
                "example.org%2Fnews%3Fx%3D1%26y%3D2",
            )
        )
        rows = engine.response(GuardedResponse(200, text=f'<div class="list">{cards}</div>'))
        self.assertEqual([row["url"] for row in rows], ["https://example.org/news?x=1&y=2"])

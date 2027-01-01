# SPDX-License-Identifier: AGPL-3.0-or-later
# Preserve descriptive test IDs for targeted runs.
# pylint: disable=invalid-name
"""Verify the protected general engine requests without network access."""

from pathlib import Path
from types import SimpleNamespace
from unittest import TestCase
from unittest.mock import Mock, patch
from urllib.parse import parse_qs, urlsplit

import yaml
from lxml.html import fromstring

from searx.engines import fynd, grokipedia, load_engine, startpagina, yahoo
from searx.network.protected import GuardedResponse
from wag_protection.ledger import CURRENT_DISPATCH


class GeneralTests(TestCase):
    """Check protected requests and result ordering."""

    @patch.object(yahoo, "logger", Mock(), create=True)
    def test_yahoo_protected_does_not_share_session_or_follow_redirect(self):
        params = {"searxng_locale": 'zh-CN', "pageno": 1, "time_range": None, "cookies": {}, "safesearch": 1}
        cache = Mock()
        token = CURRENT_DISPATCH.set(object())
        try:
            with patch.object(yahoo, 'CACHE', cache, create=True), patch.object(yahoo, 'get') as fetch:
                yahoo.request('北京 & Shanghai', params)
                url = urlsplit(params['url'])
                self.assertEqual(url.scheme, 'https')
                self.assertEqual(parse_qs(url.query)['p'], ['北京 & Shanghai'])
                self.assertNotIn('YBV', params['cookies'])
                redirect = SimpleNamespace(status_code=302, headers={'location': '/next'}, cookies={'YBV': 'v0.2'})
                self.assertIs(yahoo._yahoo_html(redirect), redirect)  # pylint: disable=protected-access
                fetch.assert_not_called()
                self.assertEqual(cache.mock_calls, [])
                html = (
                    '<div class="algo-sr"><div class="compTitle">'
                    '<a href="https://example.org/"><h3>Title</h3></a></div></div>'
                )
                rows = yahoo.response(SimpleNamespace(status_code=200, html=lambda: fromstring(html)))
                self.assertEqual(rows[0].url, 'https://example.org/')
        finally:
            CURRENT_DISPATCH.reset(token)
        with patch.object(yahoo, 'CACHE', create=True) as store:
            store.get.return_value = 'normal'
            yahoo.request('test', params)
            self.assertEqual(params['cookies']['YBV'], 'normal')

    def test_reference_query_keeps_pagination_and_publisher(self):
        params = grokipedia.request('天文 & AI', {'pageno': 2})
        url = urlsplit(params['url'])
        self.assertEqual((url.scheme, url.hostname), ('https', 'grokipedia.com'))
        self.assertEqual(parse_qs(url.query), {'query': ['天文 & AI'], 'offset': ['10'], 'limit': ['10']})
        rows = grokipedia.response(
            SimpleNamespace(json=lambda: {'results': [{'slug': 'Test', 'title': 'Test', 'snippet': 'sample'}]})
        )
        self.assertEqual(rows[0].url, 'https://grokipedia.com/page/Test')

    def test_fynd_single_request(self):
        for level in (0, 1, 2):
            params = fynd.request('北京 & AI', {'pageno': 2, 'safesearch': level})
            url = urlsplit(params.pop('url'))
            self.assertEqual((url.scheme, url.netloc), ('https', 'fynd.bot'))
            self.assertEqual(
                parse_qs(url.query), {'search': ['北京 & AI'], 'offset': ['10'], 'safe': [str(min(level, 1))]}
            )
            self.assertEqual(params, {'pageno': 2, 'safesearch': level})
        html = (
            '<div><div class="result-item"></div><div class="result-item">'
            '<a href="https://example.org/"><div class="title-line">A <b>title</b></div></a>'
            '<div class="description">Text</div><img class="preview-img" src="/preview"></div></div>'
        )
        rows = fynd.response(SimpleNamespace(html=lambda: fromstring(html)))
        self.assertEqual(len(rows), 1)
        self.assertEqual(
            (rows[0].title, rows[0].content, rows[0].thumbnail), ('A title', 'Text', 'https://fynd.bot/preview')
        )

    def test_reloado_skips_unlinked_cards_and_keeps_rank_order(self):

        defaults = Path(__file__).resolve().parents[3] / "searx" / "settings.yml"
        settings = yaml.safe_load(defaults.read_bytes())
        cfg = next(row for row in settings['engines'] if row['name'] == 'reloado')
        self.assertTrue(cfg['disabled'])
        engine = load_engine(dict(cfg, disabled=False, inactive=False))
        broken = (
            '<div class="result-item">Header</div>'
            '<div class="result-item"><div class="result-title"><a>Missing URL</a></div></div>'
            '<div class="result-item"><div class="result-title"><a href="  ">Blank</a></div></div>'
        )
        card = (
            '<div class="result-item"><div class="result-title"><a href="https://example.org/{0}">{0}</a></div>'
            '<div class="result-excerpt">Text</div></div>'
        )
        html = broken + card.format('A') + broken + card.format('B')
        rows = engine.response(GuardedResponse(200, text=html))
        self.assertEqual(
            [(row['url'], row['title'], row['content']) for row in rows],
            [('https://example.org/' + name, name, 'Text') for name in ('A', 'B')],
        )
        self.assertEqual(len(engine.response(GuardedResponse(200, text=broken))), 0)

    def test_startpagina_web_omits_google_redirects_without_guessing_destinations(self):
        direct = ['https://example.org/article', 'https://www.google.com/about', 'https://example.net/url?url=x']
        wrapped = ['https://www.google.com/url?url=opaque', 'https://google.com/url?opi=123&url=opaque']

        def parse(urls):
            cards = [{"original_url": url, "title": 'Page', "description": 'Text'} for url in urls]
            response = SimpleNamespace(json=lambda: {"results": cards, "related_searches": []})
            return [row.url for row in startpagina.response(response)]

        self.assertEqual(parse(direct[:1] + wrapped + direct[1:]), direct)
        self.assertEqual(parse(wrapped), [])

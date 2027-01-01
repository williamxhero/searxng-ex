# SPDX-License-Identifier: AGPL-3.0-or-later
# Preserve descriptive test IDs for targeted runs.
# pylint: disable=invalid-name
"""Offline checks for 360 Search under the single-send contract."""

from importlib import import_module
from types import SimpleNamespace
from unittest import TestCase
from unittest.mock import patch
from urllib.parse import parse_qs, urlsplit

from lxml.html import fromstring

from wag_protection.contract import validate_registry
from wag_protection.ledger import CURRENT_DISPATCH

engine = import_module('searx.engines.360search')


class SingleSendTest(TestCase):
    """Check single dispatch and registry identity."""

    def test_protected_query_has_no_cookie_preflight(self):
        token = CURRENT_DISPATCH.set(object())
        try:
            with (
                patch.object(engine, 'get_cookie', side_effect=AssertionError),
                patch.object(engine, 'http_get', side_effect=AssertionError),
            ):
                request = engine.request('人工智能 & AI', {'pageno': 1, 'time_range': 'day', 'headers': {}})
        finally:
            CURRENT_DISPATCH.reset(token)
        url = urlsplit(request['url'])
        self.assertEqual((url.scheme, url.netloc, url.path), ('https', 'www.so.com', '/s'))
        self.assertEqual(parse_qs(url.query), {'pn': ['1'], 'q': ['人工智能 & AI'], 'adv_t': ['d']})
        self.assertEqual(request['headers'], {})

    def test_unprotected_request_retains_upstream_cookie_handling(self):
        with patch.object(engine, 'get_cookie', return_value='fixture=1') as cookies:
            request = engine.request('test', {'pageno': 1, 'time_range': None})
        cookies.assert_called_once_with(request['url'])
        self.assertEqual(request['headers'], {'Cookie': 'fixture=1'})

    def test_first_response_uses_publisher_url_and_empty_response_stays_empty(self):
        html = """<ul><li class="res-list"><h3 class="res-title">
        <a href="/redirect" data-mdurl="https://example.org/news">新闻</a></h3>
        <p class="res-desc">摘要</p></li></ul>"""
        result = engine.response(SimpleNamespace(text=html, html=lambda: fromstring(html)))
        self.assertEqual(result, [{'title': '新闻', 'url': 'https://example.org/news', 'content': '摘要'}])
        self.assertEqual(engine.response(SimpleNamespace(text='')), [])

    def test_digit_prefix_exception_is_bound_to_one_domestic_engine(self):
        row = {
            'engine': '360search',
            'module': '360search',
            'aliases': ['360search'],
            'domestic': True,
            'capability': 'online_one_send',
            'source_digest': 'a' * 64,
            'profile': {'live_hold': False},
        }
        self.assertEqual(validate_registry([row]), [row])
        for change in ({'domestic': False}, {'module': '360other'}, {'engine': 'other', 'aliases': ['other']}):
            with self.assertRaises(ValueError):
                validate_registry([{**row, **change}])

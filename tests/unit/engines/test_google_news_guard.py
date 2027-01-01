# SPDX-License-Identifier: AGPL-3.0-or-later
# Preserve descriptive test IDs for targeted runs.
# pylint: disable=invalid-name
"""Verify single-send Google News request construction without network access."""

from unittest import TestCase
from unittest.mock import patch
from urllib.parse import parse_qs, urlsplit

from curl_cffi import CurlOpt

from searx.engines import google_news
from wag_protection.ledger import CURRENT_DISPATCH


class GoogleNewsGuardTest(TestCase):
    """Check transport options for guarded requests."""

    @patch.object(google_news, 'traits', object(), create=True)
    @patch('searx.engines.google.get_google_info', return_value={'params': {}})
    def test_only_guarded_requests_use_http_one_close(self, _info):
        for guarded in (False, True):
            params = {'pageno': 1, 'headers': {}}
            token = CURRENT_DISPATCH.set(object() if guarded else None)
            try:
                google_news.request('北京 & AI', params)
            finally:
                CURRENT_DISPATCH.reset(token)
            query = parse_qs(urlsplit(params['url']).query)
            self.assertEqual(query['tbm'], ['nws'])
            self.assertEqual(query['q'], ['北京 & AI'])
            if guarded:
                self.assertNotIn('curl_options', params)
                self.assertEqual(params['headers']['Connection'], 'close')
            else:
                self.assertEqual(params['curl_options'], {CurlOpt.FORBID_REUSE: 1})
                self.assertNotIn('Connection', params['headers'])

    @patch.object(google_news, 'traits', object(), create=True)
    @patch.object(google_news, 'google_request')
    def test_unknown_options_remain_visible_to_guard(self, _request):
        options = {CurlOpt.FORBID_REUSE: 1, CurlOpt.FOLLOWLOCATION: 1}
        params = {'curl_options': options.copy(), 'headers': {}}
        token = CURRENT_DISPATCH.set(object())
        try:
            google_news.request('news', params)
        finally:
            CURRENT_DISPATCH.reset(token)
        self.assertEqual(params['curl_options'], options)
        self.assertNotIn('Connection', params['headers'])

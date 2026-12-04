# SPDX-License-Identifier: AGPL-3.0-or-later
"""Tracker rules are cache-only while outbound protection is enabled."""

from unittest import TestCase
from unittest.mock import Mock, patch

import httpx

from searx import settings
from searx.data import tracker_patterns


class TrackerPatternsTest(TestCase):
    """Cover tracker rules startup in both protection modes."""

    def setUp(self):
        self.cache = Mock()
        self.cache.properties.return_value = None
        with patch.object(tracker_patterns, 'get_cache', return_value=self.cache):
            self.rules = tracker_patterns.TrackerPatternsDB()

    def test_protected_startup_cache(self):
        self.cache.pairs.return_value = [(r'^https://fixture\.invalid/', ([], [r'^tracker$']))]
        with (
            patch.dict(settings['outgoing'], {'wag_protection': {'enabled': True}}),
            patch.object(tracker_patterns, 'http_get', side_effect=AssertionError('protected refresh')) as fetch,
        ):
            self.rules.init()
            self.assertEqual(
                self.rules.clean_url('https://fixture.invalid/?tracker=1&q=term'),
                'https://fixture.invalid/?q=term',
            )
        fetch.assert_not_called()
        self.cache.properties.set.assert_not_called()
        self.cache.setmany.assert_not_called()

    def test_default_tracker_fetch(self):
        response = httpx.Response(200, json={'providers': {}})
        with (
            patch.dict(settings['outgoing'], {'wag_protection': {'enabled': False}}),
            patch.object(tracker_patterns, 'http_get', return_value=response) as fetch,
        ):
            self.rules.init()
        fetch.assert_called_once_with(self.rules.CLEAR_LIST_URL[0], timeout=3)
        self.cache.properties.set.assert_called_once_with('tracker_patterns loaded', 'OK')
        self.cache.setmany.assert_called_once_with([], ctx=self.rules.ctx_name)

# SPDX-License-Identifier: AGPL-3.0-or-later
# Preserve descriptive test IDs for targeted runs.
# pylint: disable=invalid-name
"""Preserve Unix seconds through ChinaSo response parsing and JSON output."""

import json
import os
import time
from unittest import TestCase
from unittest.mock import Mock, patch

from searx.engines import chinaso
from searx.webutils import JSONEncoder


def parse_stamp(value):
    response = Mock()
    entry = {'title': 'News', 'url': 'https://example.org/news', 'snippet': 'Story', 'timestamp': value}
    response.json.return_value = {'data': {'data': [entry]}}
    (row,) = chinaso.response(response)
    return json.loads(json.dumps(row, cls=JSONEncoder))['publishedDate']


class ChinaSoTest(TestCase):
    """Check publication times across host zones."""

    def test_utc_in_every_host_zone(self):
        self.addCleanup(time.tzset)
        for zone in ('UTC0', 'CST-8', 'EST5'):
            with patch.dict(os.environ, TZ=zone):
                time.tzset()
                for stamp in (1704067200, '1704067200'):
                    self.assertEqual(parse_stamp(stamp), '2024-01-01T00:00:00+00:00')

    def test_bad_stamp_keeps_article_without_an_instant(self):
        for stamp in (None, '', True, False, 0, -1, 1.23, 'yesterday', 1704067200000, '9' * 5000, []):
            self.assertIsNone(parse_stamp(stamp))

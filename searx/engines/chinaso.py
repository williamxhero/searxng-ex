# SPDX-License-Identifier: AGPL-3.0-or-later
"""ChinaSo_, a search engine for the chinese language area.

.. attention::

   ChinaSo engine does not return real URL, the links from these search
   engines violate the privacy of the users!!

   We try to find a solution for this problem, please follow `issue #4694`_.

   As long as the problem has not been resolved, these engines are
   not active in a standard setup (``inactive: true``).

.. _ChinaSo: https://www.chinaso.com/
.. _issue #4694: https://github.com/searxng/searxng/issues/4694

Configuration
=============

The engine has the following additional settings:

- :py:obj:`chinaso_news_source` (:py:obj:`ChinasoNewsSourceType`)

In the example below, ChinaSO is configured for news search.

.. code:: yaml

   - name: chinaso news
     engine: chinaso
     shortcut: chinaso
     categories: [news]
     chinaso_news_source: all


Implementations
===============

"""

import typing as t
import base64
import secrets

from urllib.parse import urlencode
from datetime import datetime, timezone

from searx.exceptions import SearxEngineAPIException
from searx.utils import html_to_text

about = {
    "website": "https://www.chinaso.com/",
    "wikidata_id": "Q10846064",
    "use_official_api": False,
    "require_api_key": False,
    "results": "JSON",
}

paging = True
time_range_support = True
results_per_page = 10
categories = []
language = "zh"

ChinasoNewsSourceType = t.Literal['CENTRAL', 'LOCAL', 'BUSINESS', 'EPAPER', 'all']
"""Filtering ChinaSo-News results by source:

- ``CENTRAL``: central publication
- ``LOCAL``: local publication
- ``BUSINESS``: business publication
- ``EPAPER``: E-Paper
- ``all``: all sources
"""
chinaso_news_source: ChinasoNewsSourceType = 'all'
"""Configure ChinaSo-News type (:py:obj:`ChinasoNewsSourceType`)."""

time_range_dict = {'day': '24h', 'week': '1w', 'month': '1m', 'year': '1y'}

base_url = "https://www.chinaso.com"


def setup(_: dict[str, t.Any]) -> bool | None:
    if chinaso_news_source not in t.get_args(ChinasoNewsSourceType):
        raise ValueError(f"Unsupported news source: {chinaso_news_source}")


def request(query, params):
    query_params = {'q': query, 'pn': params["pageno"], 'ps': results_per_page}

    if time_range_dict.get(params['time_range']):
        query_params["stime"] = time_range_dict[params['time_range']]
        query_params["etime"] = 'now'

    if chinaso_news_source != 'all':
        if chinaso_news_source == 'EPAPER':
            query_params["type"] = 'EPAPER'
        else:
            query_params["cate"] = chinaso_news_source

    params["url"] = f"{base_url}/v5/general/v1/web/search?{urlencode(query_params)}"
    cookie = {
        "uid": base64.b64encode(secrets.token_bytes(16)).decode("utf-8"),
    }
    params["cookies"] = cookie

    return params


def _result_rows(data):
    """Require explicit success for empty responses and reject upstream errors."""
    if not isinstance(data, dict) or not isinstance(data.get("data"), dict):
        raise SearxEngineAPIException("Invalid response")
    status = data.get("status")
    success = isinstance(status, int) and not isinstance(status, bool) and status == 0
    if "status" in data and not success:
        raise SearxEngineAPIException("Invalid status")

    # ChinaSo also uses an empty object with status zero for empty results.
    payload = data["data"]
    rows = payload.get("data") if payload else []
    if not isinstance(rows, list) or (not rows and not success):
        raise SearxEngineAPIException("Invalid result list")
    return rows


def response(resp):
    try:
        data = resp.json()
    except Exception as e:
        raise SearxEngineAPIException(f"Invalid response: {e}") from e

    results = []
    for entry in _result_rows(data):
        if not isinstance(entry, dict) or any(
            not isinstance(entry.get(key), str) or not entry[key].strip() for key in ("title", "url")
        ):
            raise SearxEngineAPIException("Invalid article")
        snippet = entry.get("snippet")
        if snippet is not None and not isinstance(snippet, str):
            raise SearxEngineAPIException("Invalid snippet")
        published_date = None
        # The API supplies Unix seconds. A naive local datetime loses the
        # instant when the JSON encoder serializes it on a different host.
        stamp = entry.get("timestamp")
        # JSON booleans must never count as integers.
        # pylint: disable-next=unidiomatic-typecheck
        if type(stamp) is int or (isinstance(stamp, str) and stamp.isascii() and stamp.isdecimal()):
            try:
                seconds = int(stamp)
                if 0 < seconds < 100_000_000_000:
                    published_date = datetime.fromtimestamp(seconds, tz=timezone.utc)
            except (ValueError, OverflowError, OSError):
                pass

        results.append(
            {
                'title': html_to_text(entry["title"]),
                'url': entry["url"],
                'content': html_to_text(snippet or ""),
                'publishedDate': published_date,
            }
        )
    return results

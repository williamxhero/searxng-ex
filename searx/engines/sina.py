# SPDX-License-Identifier: AGPL-3.0-or-later
"""Sina news search. Only the numeric source epoch establishes an instant."""

import re
from datetime import datetime, timedelta, timezone
from urllib.parse import urlencode, urlsplit

from searx.exceptions import SearxEngineAPIException
from searx.utils import html_to_text

about = {
    "website": "https://search.sina.com.cn",
    "wikidata_id": "Q938668",
    "use_official_api": False,
    "require_api_key": False,
    "results": "JSON",
}

categories = ["news"]
language = "zh"
paging = True
time_range_support = True
time_range_map = {"day": "d", "week": "w", "month": "m", "year": "y"}


def request(query, params):
    args = {"q": query, "tp": "mix", "sort": 0, "page": params["pageno"], "size": 10}
    if params["time_range"]:
        args["from"] = "advanced_search"
        args["time"] = time_range_map[params["time_range"]]
    else:
        args["from"] = "search_result"
    params["url"] = "https://search.sina.com.cn/api/search?" + urlencode(args)
    return params


def _publication(row):
    epoch = row.get("ctime")
    # JSON booleans must never count as integers.
    # pylint: disable-next=unidiomatic-typecheck
    if type(epoch) is not int or not 0 < epoch < 10**10:
        return None
    instant = datetime.fromtimestamp(epoch, timezone.utc)
    local = instant.astimezone(timezone(timedelta(hours=8))).strftime("%Y-%m-%d %H:%M:%S")
    # Recent items display a rounded age instead of a second absolute date.
    # Never convert relative labels into timestamps.
    for key in ("time", "dataTime"):
        value = row.get(key)
        if value in (None, "", local):
            continue
        if not isinstance(value, str) or not re.fullmatch(r"刚刚|[0-9]{1,3}(?:秒|分钟|小时)前", value):
            return None
    return instant


def _link(value):
    if not isinstance(value, str):
        return ""
    try:
        url = urlsplit(value)
        if url.scheme in ("https", "http") and url.hostname and url.username is None and url.password is None:
            return value
    except ValueError:
        pass
    return ""


def response(resp):
    payload = resp.json()
    # JSON booleans must never count as integers.
    # pylint: disable-next=unidiomatic-typecheck
    if not isinstance(payload, dict) or type(payload.get("code")) is not int or payload["code"] != 0:
        raise SearxEngineAPIException("Sina news API error")
    data = payload.get("data")
    if not isinstance(data, dict) or not isinstance(data.get("list"), list):
        raise SearxEngineAPIException("Missing Sina news list")
    results = []
    for row in data["list"]:
        if not isinstance(row, dict) or not isinstance(row.get("title"), str):
            continue
        title = html_to_text(row["title"]).strip()
        url = _link(row.get("url"))
        if not title or not url:
            continue
        intro = row.get("intro")
        item = {"url": url, "title": title, "content": html_to_text(intro) if isinstance(intro, str) else ""}
        if thumbnail := _link(row.get("thumb")):
            item["thumbnail"] = thumbnail
        if published := _publication(row):
            item["publishedDate"] = published
        results.append(item)
    return results

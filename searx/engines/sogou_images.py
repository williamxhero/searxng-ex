# SPDX-License-Identifier: AGPL-3.0-or-later
"""Sogou-Images: A search engine for retrieving images from Sogou."""

import json
import re
from urllib.parse import urlencode

# about
about = {
    "website": "https://pic.sogou.com/",
    "wikidata_id": "Q7554565",
    "use_official_api": False,
    "require_api_key": False,
    "results": "HTML",
}

# engine dependent config
categories = ["images"]
paging = True

base_url = "https://pic.sogou.com"


def request(query, params):
    query_params = {
        "query": query,
        "start": (params["pageno"] - 1) * 48,
    }

    params["url"] = f"{base_url}/pics?{urlencode(query_params)}"
    return params


def _url(value):
    return isinstance(value, str) and re.fullmatch(r"https?://[^\s/\\?#]+/[^\s\\]*", value)


def response(resp):
    match = re.search(r'window\.__INITIAL_STATE__\s*=\s*', resp.text)
    if not match:
        raise ValueError("Missing Sogou image state")

    # The next token can be </script> without a semicolon. Decode exactly
    # one JSON value, including any literal }; inside a title.
    state, _ = json.JSONDecoder().raw_decode(resp.text, match.end())
    items = state["searchList"]["searchList"]
    if not isinstance(items, list):
        raise ValueError("Invalid Sogou image list")

    results = []
    for item in items:
        if not isinstance(item, dict):
            continue
        page = item.get("url")
        image = next((item[k] for k in ("oriPicUrl", "picUrl") if _url(item.get(k))), None)
        if not image or not _url(page) or page == image:
            continue
        thumb = next((item[k] for k in ("thumbUrl", "picUrl") if _url(item.get(k))), "")
        results.append(
            {
                "template": "images.html",
                "url": page,
                "thumbnail_src": thumb,
                "img_src": image,
                "content": item.get("content_major") or "",
                "title": item.get("title") or item.get("content_major") or "",
                "source": item.get("ch_site_name") or "",
            }
        )
    return results

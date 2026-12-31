# SPDX-License-Identifier: AGPL-3.0-or-later
"""Fynd general search using a single HTML request."""

from urllib.parse import urlencode, urljoin, urlsplit

from searx.result_types import EngineResults
from searx.utils import extract_text

about = {
    "website": "https://fynd.bot",
    "use_official_api": False,
    "require_api_key": False,
    "results": "HTML",
}
categories = ["general"]
paging = True
safesearch = True
results_per_page = 10


def request(query, params):
    args = {
        "search": query,
        "offset": (params["pageno"] - 1) * results_per_page,
        "safe": int(params["safesearch"] != 0),
    }
    params["url"] = about["website"] + "/?" + urlencode(args)
    return params


def response(resp) -> EngineResults:
    results = EngineResults()
    for item in resp.html().xpath('//div[contains(@class, "result-item")]'):
        href = item.xpath('string(.//a/@href)').strip()
        title = extract_text(item.xpath('.//div[contains(@class, "title-line")]'))
        if not href or not title:
            continue
        url = urljoin(about["website"], href)
        if urlsplit(url).scheme not in ("http", "https"):
            continue
        preview = item.xpath('string(.//img[contains(@class, "preview-img")]/@src)')
        results.add(
            results.types.MainResult(
                url=url,
                title=title,
                content=extract_text(item.xpath('.//div[contains(@class, "description")]')),
                thumbnail=urljoin(about["website"], preview) if preview else "",
            )
        )
    return results

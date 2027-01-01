# SPDX-License-Identifier: AGPL-3.0-or-later
"""Kozmonavt directory search with a fixed single-request endpoint."""

from urllib.parse import parse_qs, urlencode, urlsplit

from searx.utils import extract_text

base_url = "https://kozmonavt.su"
about = {
    "website": base_url,
    "description": "Web site directory with its own index",
    "use_official_api": False,
    "require_api_key": False,
    "results": "HTML",
}
categories = ["general"]
paging = False


def request(query, params):
    params["url"] = base_url + "/s?" + urlencode({"q": query})
    return params


def _target(href):
    try:
        targets = parse_qs(urlsplit(href).query, keep_blank_values=True).get("q", [])
        if len(targets) != 1:
            return None
        target = targets[0]
        if "\\" in target or any(char.isspace() or not char.isprintable() for char in target):
            return None
        link = urlsplit("https://" + target)
        if not link.hostname or "." not in link.hostname or link.username is not None or link.port is not None:
            return None
        return link._replace(path=link.path or "/").geturl()
    except ValueError:
        return None


def response(resp):
    results = []
    for card in resp.html().xpath("//div[contains(@class, 'list')]/section"):
        links = card.xpath(".//a[contains(@href, '?q=')]")
        if not links:
            continue
        url = _target(links[0].get("href"))
        title = extract_text(card.xpath(".//div[@class='title'][normalize-space()]")) or extract_text(links[0])
        if url and title:
            content = extract_text(card.xpath(".//div[contains(@class, 'snip')]")) or ""
            results.append({"url": url, "title": title, "content": content})
    return results

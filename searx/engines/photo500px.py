# SPDX-License-Identifier: AGPL-3.0-or-later
"""Single-page photo search derived from the bundled 500px adapter."""

import re

about = {
    "website": "https://500px.com",
    "use_official_api": False,
    "require_api_key": False,
    "results": "JSON",
}
categories = ["images"]
paging = False
safesearch = True

_SEARCH = """query searchResource($keyword: String!) {
  searchResource(keyword: $keyword, type: TEXT, first: 30, resourceTypes: [PHOTO],
                 sort: RELEVANCE, excludeNsfw: true) {
    edges { node { ... on Photo {
      id title description isNsfw urls { size_600 size_1024 size_2048 size_4k }
    } } }
  }
}"""


def request(query, params):
    params["url"] = "https://api-neo.500px.com/graphql"
    params["method"] = "POST"
    params["json"] = {"operationName": "searchResource", "variables": {"keyword": query}, "query": _SEARCH}


def _image(value):
    return isinstance(value, str) and re.fullmatch(
        r"https://cdn-resize-prod-com\.500px\.cloud/photo/[0-9]+/[^\s\\#]+", value
    )


def response(resp):
    payload = resp.json()
    if payload.get("errors"):
        raise ValueError("500px returned a GraphQL error")
    results = []
    for edge in payload["data"]["searchResource"]["edges"]:
        node = edge.get("node") or {}
        photo = node.get("id")
        if (
            node.get("isNsfw") is not False
            or not isinstance(photo, str)
            or not re.fullmatch(r"[\w-]+", photo, re.ASCII)
        ):
            continue
        urls = node.get("urls") or {}
        thumb = urls.get("size_600")
        image = next((urls[k] for k in ("size_4k", "size_2048", "size_1024") if _image(urls.get(k))), None)
        if image and _image(thumb) and image != thumb:
            results.append(
                {
                    "template": "images.html",
                    "url": f"https://500px.com/photo/{photo}",
                    "title": node.get("title") or "500px",
                    "content": node.get("description") or "",
                    "img_src": image,
                    "thumbnail_src": thumb,
                }
            )
    return results

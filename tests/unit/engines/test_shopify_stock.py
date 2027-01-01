# SPDX-License-Identifier: AGPL-3.0-or-later
"""Check Shopify photo download links."""

import unittest

from searx.engines.shopify_stock import _get_download_url


class TestShopifyStock(unittest.TestCase):
    """Keep the complete photo slug across source URL variants."""

    def test_download_url(self):
        page = "https://www.shopify.com/stock-photos/photos/snow-peak"
        for suffix in ("", "?q=snow", "/", "#gallery", "/?q=snow#gallery"):
            with self.subTest(suffix=suffix):
                self.assertEqual(_get_download_url(page + suffix), page + "/download?quality=premium")

# SPDX-License-Identifier: AGPL-3.0-or-later
"""Classify Sogou redirects without sending a second request."""

import unittest
from types import SimpleNamespace
from unittest.mock import AsyncMock, patch

import httpx

from searx.engines import sogou
from searx.exceptions import SearxEngineCaptchaException, SearxEngineResponseException
from searx.network.network import Network
from wag_protection import EngineFailure


class TestSogouRedirect(unittest.IsolatedAsyncioTestCase):
    """Cover challenge signals and the single-request policy."""

    def test_challenge_locations(self):
        for location in (
            "http://www.sogou.com/antispider/verify",
            "https://www.sogou.com/ANTISPIDER",
            "/captcha/index.html",
            "//captcha.sogou.com/verify",
            "https://www.sogou.com/check/captcha.jsp?x=1",
        ):
            with self.subTest(location=location), self.assertRaises(SearxEngineCaptchaException):
                sogou.response(SimpleNamespace(status_code=302, headers={"location": location}))

    def test_other_redirects(self):
        for location in ("", "/web?query=captcha", "//not-sogou.com/captcha", "https://[", "/captchainfo"):
            with self.subTest(location=location), self.assertRaises(SearxEngineResponseException) as ctx:
                sogou.response(SimpleNamespace(status_code=302, headers={"location": location}))
            self.assertIs(type(ctx.exception), SearxEngineResponseException)

    async def test_single_request(self):
        for host, path, expected in (
            ("www.sogou.com", "/captcha", SearxEngineCaptchaException),
            ("www.sogou.com", "/web?query=captcha", EngineFailure),
            ("pic.sogou.com", "/captcha", EngineFailure),
        ):
            url = f"https://{host}/web"
            client = AsyncMock()
            client.request.return_value = httpx.Response(302, headers={"Location": path})
            network = SimpleNamespace(_get_client=AsyncMock(return_value=client))
            with patch("searx.network.protected._dispatch"), self.assertRaises(expected) as ctx:
                # Exercise the transport boundary directly without a live request.
                # pylint: disable-next=protected-access
                await Network._call_protected_client(network, False, "GET", url, allow_redirects=True)
            client.request.assert_awaited_once_with("GET", url, follow_redirects=False)
            if expected is EngineFailure:
                self.assertEqual(ctx.exception.outcome, "redirect_refused")

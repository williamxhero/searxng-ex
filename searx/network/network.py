# SPDX-License-Identifier: AGPL-3.0-or-later
# pylint: disable=global-statement
# pylint: disable=missing-module-docstring, missing-class-docstring

__all__ = ["get_network"]

import typing as t
from collections.abc import Generator
from contextlib import asynccontextmanager, contextmanager


import atexit
import asyncio
import ipaddress
import threading
from itertools import cycle
from ssl import SSLContext

import httpx
from curl_cffi import CurlHttpVersion
from curl_cffi.requests.exceptions import (
    ConnectionError as CurlConnectionError,
    ProxyError as CurlProxyError,
    RequestException,
)

from searx import logger, sxng_debug
from searx.extended_types import SXNG_Response
from .client import (
    new_client,
    new_curl_client,
    get_loop,
    DEFAULT_IMPERSONATE,
    NO_IMPERSONATE,
    CurlAsyncClient,
)
from .raise_for_httperror import raise_for_httperror, raise_for_sogou_redirect

logger = logger.getChild('network')
DEFAULT_NAME = '__DEFAULT__'
NETWORKS: dict[str, "Network"] = {}
_INITIALIZE_LOCK = threading.Lock()
_REGISTRY_LOCK = threading.Lock()
# requests compatibility when reading proxy settings from settings.yml
PROXY_PATTERN_MAPPING = {
    'http': 'http://',
    'https': 'https://',
    'socks4': 'socks4://',
    'socks5': 'socks5://',
    'socks5h': 'socks5h://',
    'http:': 'http://',
    'https:': 'https://',
    'socks4:': 'socks4://',
    'socks5:': 'socks5://',
    'socks5h:': 'socks5h://',
}

ADDRESS_MAPPING = {'ipv4': '0.0.0.0', 'ipv6': '::'}


class _NetworkLifecycle:
    """Admission and drain state, owned exclusively by the HTTP event loop."""

    def __init__(self):
        self.tasks = {}
        self.idle = asyncio.Event()
        self.idle.set()
        self.draining = False
        self.close_lock = asyncio.Lock()
        self.client_lock = asyncio.Lock()

    def begin_drain(self):
        self.draining = True

    def check_close_owner(self):
        if asyncio.current_task() in self.tasks:
            raise RuntimeError('cannot close a network from its active operation')

    @contextmanager
    def lease(self):
        task = asyncio.current_task()
        if self.draining:
            raise RuntimeError('network generation is draining')
        self.tasks[task] = self.tasks.get(task, 0) + 1
        self.idle.clear()
        try:
            yield
        finally:
            self.tasks[task] -= 1
            if not self.tasks[task]:
                del self.tasks[task]
            if not self.tasks:
                self.idle.set()


@t.final
class Network:

    __slots__ = (
        'enable_http',
        'verify',
        'enable_http2',
        'enable_http3',
        'max_connections',
        'max_keepalive_connections',
        'keepalive_expiry',
        'local_addresses',
        'proxies',
        'using_tor_proxy',
        'max_redirects',
        'retries',
        'retry_on_http_error',
        '_local_addresses_cycle',
        '_proxies_cycle',
        '_clients',
        '_guarded_ssl_context',
        '_lifecycle',
        '_logger',
        'protected',
    )

    _TOR_CHECK_RESULT = {}
    _CLIENT_KWARGS = ('verify', 'max_redirects', 'impersonate', 'curl_options', 'enable_http3')

    def __init__(
        # pylint: disable=too-many-arguments
        self,
        enable_http: bool = True,
        verify: bool = True,
        enable_http2: bool = False,
        max_connections: int = None,  # pyright: ignore[reportArgumentType]
        max_keepalive_connections: int = None,  # pyright: ignore[reportArgumentType]
        keepalive_expiry: float = None,  # pyright: ignore[reportArgumentType]
        proxies: str | dict[str, str] | None = None,
        using_tor_proxy: bool = False,
        local_addresses: str | list[str] | None = None,
        retries: int = 0,
        retry_on_http_error: bool = False,
        max_redirects: int = 30,
        logger_name: str = None,  # pyright: ignore[reportArgumentType]
        protected: bool = False,
        *,
        enable_http3: bool = False,
    ):

        self.protected = protected
        self.enable_http = enable_http
        self.verify = verify
        self.enable_http2 = enable_http2
        self.enable_http3 = enable_http3
        self.max_connections = max_connections
        self.max_keepalive_connections = max_keepalive_connections
        self.keepalive_expiry = keepalive_expiry
        # Keep a protected generation's mount configuration independent of later settings edits.
        self.proxies = (
            {pattern: urls if isinstance(urls, str) else list(urls) for pattern, urls in proxies.items()}
            if protected and isinstance(proxies, dict)
            else proxies
        )
        self.using_tor_proxy = using_tor_proxy
        self.local_addresses = local_addresses
        self.retries = retries
        self.retry_on_http_error = retry_on_http_error
        self.max_redirects = max_redirects
        self._local_addresses_cycle = self.get_ipaddress_cycle()
        self._proxies_cycle = self.get_proxy_cycles()
        self._clients = {}
        self._guarded_ssl_context: SSLContext | None = None
        self._lifecycle = _NetworkLifecycle()
        self._logger = logger.getChild(logger_name) if logger_name else logger
        self.check_parameters()

    def check_parameters(self):
        if self.protected:
            from wag_protection import ProtectionError  # pylint: disable=import-outside-toplevel

            if self.using_tor_proxy or any(
                httpx.URL(url).scheme not in ('http', 'https') for _, urls in self.iter_proxies() for url in urls
            ):
                raise ProtectionError('route_unsupported')
        for address in self.iter_ipaddresses():
            if '/' in address:
                ipaddress.ip_network(address, False)
            else:
                ipaddress.ip_address(address)

        if self.proxies is not None and not isinstance(self.proxies, (str, dict)):
            raise ValueError('proxies type has to be str, dict or None')

    def iter_ipaddresses(self) -> Generator[str]:
        local_addresses = self.local_addresses
        if not local_addresses:
            return
        if isinstance(local_addresses, str):
            local_addresses = [local_addresses]
        yield from local_addresses

    def get_ipaddress_cycle(self):
        while True:
            count = 0
            for address in self.iter_ipaddresses():
                if '/' in address:
                    for a in ipaddress.ip_network(address, False).hosts():
                        yield str(a)
                        count += 1
                else:
                    a = ipaddress.ip_address(address)
                    yield str(a)
                    count += 1
            if count == 0:
                yield None

    def iter_proxies(self) -> Generator[tuple[str, list[str]]]:
        if not self.proxies:
            return
        # https://www.python-httpx.org/compatibility/#proxy-keys
        if isinstance(self.proxies, str):
            yield 'all://', [self.proxies]
        else:
            for pattern, proxy_url in self.proxies.items():
                pattern: str = PROXY_PATTERN_MAPPING.get(pattern, pattern)
                if isinstance(proxy_url, str):
                    proxy_url = [proxy_url]
                yield pattern, proxy_url

    def get_proxy_cycles(self) -> Generator[tuple[tuple[str, str], ...], str, str]:  # not sure type is correct
        proxy_settings: dict[str, t.Any] = {}
        for pattern, proxy_urls in self.iter_proxies():
            proxy_settings[pattern] = cycle(proxy_urls)
        while True:
            # pylint: disable=stop-iteration-return
            yield tuple((pattern, next(proxy_url_cycle)) for pattern, proxy_url_cycle in proxy_settings.items())

    _HTTP_VERSION = {
        int(CurlHttpVersion.V1_0): "HTTP/1.0",
        int(CurlHttpVersion.V1_1): "HTTP/1.1",
        int(CurlHttpVersion.V2_0): "HTTP/2",
        int(CurlHttpVersion.V2TLS): "HTTP/2",
        int(CurlHttpVersion.V2_PRIOR_KNOWLEDGE): "HTTP/2",
        int(CurlHttpVersion.V3): "HTTP/3",
        int(CurlHttpVersion.V3ONLY): "HTTP/3",
    }

    async def log_response(self, response):
        request = getattr(response, 'request', None)
        http_version = getattr(response, 'http_version', '')
        if isinstance(http_version, int):
            http_version = self._HTTP_VERSION.get(http_version, str(http_version))
        reason = getattr(response, 'reason_phrase', None) or getattr(response, 'reason', '')
        response_line = f"{http_version} {response.status_code} {reason}".strip()
        content_type = response.headers.get("Content-Type")
        content_type = f' ({content_type})' if content_type else ''
        method = request.method if request else '?'
        url = request.url if request else getattr(response, 'url', '?')
        self._logger.debug(f'HTTP Request: {method} {url} "{response_line}"{content_type}')

    @staticmethod
    async def check_tor_proxy(client: CurlAsyncClient, proxies) -> bool:
        if proxies in Network._TOR_CHECK_RESULT:
            return Network._TOR_CHECK_RESULT[proxies]

        if not proxies or not all(url.startswith('socks5h://') for _, url in proxies):
            Network._TOR_CHECK_RESULT[proxies] = False
            return False

        response = await client.get("https://check.torproject.org/api/ip", timeout=10)
        result = bool(response.json()["IsTor"])
        Network._TOR_CHECK_RESULT[proxies] = result
        return result

    async def get_client(
        self,
        verify: bool | str | None = None,
        max_redirects: int | None = None,
        impersonate: str | None = None,
        curl_options: dict[int, t.Any] | None = None,
        enable_http3: bool | None = None,
    ):
        with self._lifecycle.lease():
            return await self._get_client(verify, max_redirects, impersonate, curl_options, enable_http3)

    async def _get_client(
        self, verify=None, max_redirects=None, impersonate=None, curl_options=None, enable_http3=None
    ):
        # Internal retries belong to the already-admitted operation, not a new lease.
        async with self._lifecycle.client_lock:
            return await self._create_client(verify, max_redirects, impersonate, curl_options, enable_http3)

    def _new_client(self, verify, max_redirects, proxies, local_address):
        return new_client(
            self.enable_http,
            verify,
            self.enable_http2,
            self.max_connections,
            self.max_keepalive_connections,
            self.keepalive_expiry,
            proxies,
            local_address,
            0,
            max_redirects,
            self.log_response if sxng_debug and not self.protected else None,
            protected=self.protected,
        )

    async def _preflight_guarded_mounts(self):
        from wag_protection import ProtectionError  # pylint: disable=import-outside-toplevel

        context = httpx.create_ssl_context(verify=self.verify, trust_env=False)
        routes = dict(self.iter_proxies())
        if any(not urls for urls in routes.values()):
            raise ProtectionError('route_unsupported')
        mounts = [{}]
        mounts.extend({pattern: url} for pattern, urls in routes.items() for url in urls)
        for proxies in mounts:
            async with self._new_client(context, self.max_redirects, proxies, None):
                pass
        self._guarded_ssl_context = context

    def _check_client_options(self, verify, impersonate, curl_options, enable_http3):
        if self.protected and self.using_tor_proxy:
            from wag_protection import ProtectionError  # pylint: disable=import-outside-toplevel

            raise ProtectionError('route_unsupported')
        from searx import settings  # pylint: disable=import-outside-toplevel

        if settings['outgoing'].get('wag_protection', {}).get('enabled', False) is not False and not self.protected:
            from wag_protection import ProtectionError  # pylint: disable=import-outside-toplevel

            raise ProtectionError('capability_refused')

        if self.protected:
            from wag_protection import ProtectionError  # pylint: disable=import-outside-toplevel
            from .protected import _dispatch  # pylint: disable=import-outside-toplevel

            _dispatch()
            if curl_options or enable_http3 is True or impersonate not in (None, DEFAULT_IMPERSONATE, NO_IMPERSONATE):
                raise ProtectionError('route_unsupported')
            if self._guarded_ssl_context is not None and verify is not None and verify != self.verify:
                raise ProtectionError('route_unsupported')

    async def _create_client(self, verify, max_redirects, impersonate, curl_options, enable_http3):
        self._check_client_options(verify, impersonate, curl_options, enable_http3)
        if self.protected:
            verify = self._guarded_ssl_context or (self.verify if verify is None else verify)
        else:
            verify = self.verify if verify is None else verify
            impersonate = impersonate or DEFAULT_IMPERSONATE
            enable_http3 = self.enable_http3 if enable_http3 is None else enable_http3

        max_redirects = self.max_redirects if max_redirects is None else max_redirects
        local_address = next(self._local_addresses_cycle)
        proxies = next(self._proxies_cycle)
        if self.protected:
            key = ('protected', verify, max_redirects, local_address, proxies)
        else:
            curl_key = tuple(sorted((int(k), v) for k, v in (curl_options or {}).items()))
            key = ('curl', verify, max_redirects, local_address, proxies, impersonate, curl_key, enable_http3)

        if key not in self._clients or self._clients[key].is_closed:
            if self.protected:
                client = self._new_client(verify, max_redirects, dict(proxies), local_address)
            else:
                client = new_curl_client(
                    self.enable_http,
                    verify,
                    self.enable_http2,
                    enable_http3,
                    self.max_connections,
                    dict(proxies),
                    local_address,
                    max_redirects,
                    impersonate=impersonate,
                    curl_options=curl_options,
                )
            try:
                if self.using_tor_proxy and not await self.check_tor_proxy(client, proxies):
                    error = httpx.ProxyError if self.protected else CurlProxyError
                    raise error('Network configuration problem: not using Tor')
            except BaseException:
                self._clients[key] = client
                try:
                    await client.aclose()
                except BaseException:
                    self._lifecycle.begin_drain()
                    raise
                raise
            self._clients[key] = client
        return self._clients[key]

    async def aclose(self):
        # Retirement is irreversible, including cancellation/partial close failure.
        self._lifecycle.check_close_owner()
        self._lifecycle.begin_drain()
        async with self._lifecycle.close_lock:
            await self._lifecycle.idle.wait()
            results = await asyncio.gather(
                *[client.aclose() for client in self._clients.values()], return_exceptions=True
            )
            for result in results:
                if isinstance(result, BaseException):
                    raise result
            self._clients.clear()

    @staticmethod
    def extract_kwargs_clients(kwargs: dict[str, t.Any]) -> dict[str, t.Any]:
        return {key: kwargs.pop(key) for key in Network._CLIENT_KWARGS if key in kwargs}

    @staticmethod
    def extract_do_raise_for_httperror(kwargs: dict[str, t.Any]):
        do_raise_for_httperror = True
        if 'raise_for_httperror' in kwargs:
            do_raise_for_httperror = kwargs['raise_for_httperror']
            del kwargs['raise_for_httperror']
        return do_raise_for_httperror

    def patch_response(self, response, do_raise_for_httperror: bool) -> SXNG_Response:
        if isinstance(response, httpx.Response):
            response = t.cast(SXNG_Response, response)
            response.ok = not response.is_error
        if do_raise_for_httperror:
            try:
                raise_for_httperror(response)
            except:
                request = getattr(response, 'request', None)
                method = request.method if request else '?'
                url = request.url if request else getattr(response, 'url', '?')
                self._logger.warning(f"HTTP Request failed: {method} {url}")
                raise
        return response

    def is_valid_response(self, response: httpx.Response):
        # pylint: disable=too-many-boolean-expressions
        if (
            (self.retry_on_http_error is True and 400 <= response.status_code <= 599)
            or (isinstance(self.retry_on_http_error, list) and response.status_code in self.retry_on_http_error)
            or (isinstance(self.retry_on_http_error, int) and response.status_code == self.retry_on_http_error)
        ):
            return False
        return True

    async def _call_protected_client(self, stream: bool, method: str, url: str, **kwargs: t.Any) -> SXNG_Response:
        from wag_protection import EngineFailure, ProtectionError  # pylint: disable=import-outside-toplevel
        from .protected import _dispatch  # pylint: disable=import-outside-toplevel

        _dispatch()
        if stream:
            raise ProtectionError('helper_refused')
        do_raise = Network.extract_do_raise_for_httperror(kwargs)
        kwargs_clients = Network.extract_kwargs_clients(kwargs)
        kwargs.pop('allow_redirects', None)
        kwargs['follow_redirects'] = False
        client = await self._get_client(**kwargs_clients)
        client.cookies = httpx.Cookies(kwargs.pop('cookies', None))
        try:
            response = await client.request(method, url, **kwargs)
        except httpx.TimeoutException:
            raise EngineFailure('timeout') from None
        if 300 <= response.status_code < 400:
            # Protected redirects never reach the engine parser.
            if httpx.URL(url).host == 'www.sogou.com':
                raise_for_sogou_redirect(response.headers.get('location', ''))
            raise EngineFailure('redirect_refused')
        response.ok = not response.is_error
        if do_raise:
            raise_for_httperror(response)
        return response

    async def call_client(self, stream: bool, method: str, url: str, **kwargs: t.Any) -> SXNG_Response:
        if stream:
            return self._stream_context(method, url, **kwargs)
        with self._lifecycle.lease():
            return await self._call_client(False, method, url, **kwargs)

    async def _call_client(self, stream: bool, method: str, url: str, **kwargs: t.Any) -> SXNG_Response:
        if self.protected:
            return await self._call_protected_client(stream, method, url, **kwargs)
        retries = self.retries
        was_disconnected = False
        do_raise_for_httperror = Network.extract_do_raise_for_httperror(kwargs)
        kwargs_clients = Network.extract_kwargs_clients(kwargs)
        self._logger.debug("curl_cffi client options: %s", kwargs_clients)
        while retries >= 0:  # pragma: no cover
            client = await self._get_client(**kwargs_clients)
            try:
                method = method.upper()
                if stream:
                    return client.stream(method, url, **kwargs)
                response = await client.request(method, url, **kwargs)
                if sxng_debug:
                    await self.log_response(response)
                if self.is_valid_response(response) or retries <= 0:
                    return self.patch_response(response, do_raise_for_httperror)
                await client.aclose()
            except CurlConnectionError as error:
                if not was_disconnected:
                    was_disconnected = True
                    await client.aclose()
                    self._logger.warning('ConnectionError: the server has disconnected, retrying')
                    continue
                if retries <= 0:
                    raise error
            except RequestException as error:
                if retries <= 0:
                    raise error
            retries -= 1

    async def request(self, method: str, url: str, **kwargs: t.Any) -> SXNG_Response:
        return await self.call_client(False, method, url, **kwargs)

    @asynccontextmanager
    async def _stream_context(self, method: str, url: str, **kwargs):
        with self._lifecycle.lease():
            async with await self._call_client(True, method, url, **kwargs) as response:
                yield response

    async def stream(self, method: str, url: str, **kwargs):
        return await self.call_client(True, method, url, **kwargs)

    @classmethod
    async def aclose_all(cls, networks=None):
        # pylint: disable=protected-access
        networks = list(dict.fromkeys(NETWORKS.values() if networks is None else networks))
        # Check every owner before retiring any peer, then close admission before awaiting.
        for network in networks:
            network._lifecycle.check_close_owner()
        for network in networks:
            network._lifecycle.begin_drain()
        await asyncio.gather(*[network._lifecycle.idle.wait() for network in networks])
        results = await asyncio.gather(*[network.aclose() for network in networks], return_exceptions=True)
        for result in results:
            if isinstance(result, BaseException):
                raise result


def get_network(name: str | None = None) -> "Network":
    with _REGISTRY_LOCK:
        return NETWORKS.get(name or DEFAULT_NAME)  # pyright: ignore[reportReturnType]


def check_network_configuration():
    async def check():
        exception_count = 0
        for network in NETWORKS.values():
            if network.using_tor_proxy:
                try:
                    await network.get_client()
                except Exception:  # pylint: disable=broad-except
                    network._logger.exception('Error')  # pylint: disable=protected-access
                    exception_count += 1
        return exception_count

    future = asyncio.run_coroutine_threadsafe(check(), get_loop())
    exception_count = future.result()
    if exception_count > 0:
        raise RuntimeError("Invalid network configuration")


def initialize(
    settings_engines: list[dict[str, t.Any]] = None,  # pyright: ignore[reportArgumentType]
    settings_outgoing: dict[str, t.Any] = None,  # pyright: ignore[reportArgumentType]
) -> None:
    # Serialize reloads without holding the short registry lock across draining.
    with _INITIALIZE_LOCK:
        _initialize(settings_engines, settings_outgoing)


def _initialize(settings_engines, settings_outgoing):
    # pylint: disable=import-outside-toplevel)
    from searx.engines import engines
    from searx import settings

    # pylint: enable=import-outside-toplevel)

    settings_engines = settings_engines or settings['engines']
    settings_outgoing = settings_outgoing or settings['outgoing']
    protection_enabled = settings_outgoing.get('wag_protection', {}).get('enabled') is True
    old_networks = list(dict.fromkeys(NETWORKS.values()))
    if protection_enabled and old_networks:
        # Retirement precedes guarded preflight. A failure cannot revive an old pool.
        _close_network_generation(old_networks)

    # Default parameters for AsyncHTTPTransport. See its implementation for the
    # corresponding defaults in the pinned httpx dependency.
    default_params: dict[str, t.Any] = {
        'enable_http': False,
        'verify': settings_outgoing['verify'],
        'enable_http2': settings_outgoing['enable_http2'],
        'enable_http3': False,
        'max_connections': settings_outgoing['pool_connections'],
        'max_keepalive_connections': settings_outgoing['pool_maxsize'],
        'keepalive_expiry': settings_outgoing['keepalive_expiry'],
        'local_addresses': settings_outgoing['source_ips'],
        'using_tor_proxy': settings_outgoing['using_tor_proxy'],
        'proxies': settings_outgoing['proxies'],
        'max_redirects': settings_outgoing['max_redirects'],
        'retries': settings_outgoing['retries'],
        'retry_on_http_error': False,
    }

    def new_network(params: dict[str, t.Any], logger_name: str | None = None):
        nonlocal default_params
        result = {}
        result.update(default_params)  # pyright: ignore[reportUnknownMemberType]
        result.update(params)  # pyright: ignore[reportUnknownMemberType]
        if protection_enabled:
            result['protected'] = True
        if logger_name:
            result['logger_name'] = logger_name
        return Network(**result)  # type: ignore

    def iter_networks():
        nonlocal settings_engines
        for engine_spec in settings_engines:
            engine_name = engine_spec['name']
            engine = engines.get(engine_name)
            if engine is None:
                continue
            network = getattr(engine, 'network', None)
            yield engine_name, engine, network

    new_networks = {}
    new_networks[DEFAULT_NAME] = new_network({}, logger_name='default')
    new_networks['ipv4'] = new_network({'local_addresses': '0.0.0.0'}, logger_name='ipv4')
    new_networks['ipv6'] = new_network({'local_addresses': '::'}, logger_name='ipv6')

    # define networks from outgoing.networks
    for network_name, network in settings_outgoing['networks'].items():
        new_networks[network_name] = new_network(network, logger_name=network_name)

    # define networks from engines.[i].network (except references)
    for engine_name, engine, network in iter_networks():
        if network is None:
            network = {
                attribute_name: getattr(engine, attribute_name, attribute_value)
                for attribute_name, attribute_value in default_params.items()
            }
            new_networks[engine_name] = new_network(network, logger_name=engine_name)
        elif isinstance(network, dict):
            new_networks[engine_name] = new_network(network, logger_name=engine_name)

    # define networks from engines.[i].network (references)
    for engine_name, engine, network in iter_networks():
        if isinstance(network, str):
            new_networks[engine_name] = new_networks[network]

    # the /image_proxy endpoint has a dedicated network.
    # same parameters than the default network, but HTTP/2 is disabled.
    # It decreases the CPU load average, and the total time is more or less the same
    if 'image_proxy' not in new_networks:
        new_networks['image_proxy'] = new_network({'enable_http2': False}, logger_name='image_proxy')

    if protection_enabled:
        _run_network_lifecycle(_preflight_network_generation(new_networks.values()))
    elif old_networks:
        # Unprotected reloads retain their previous candidate-validation barrier.
        _close_network_generation(old_networks)
    # Old references remain permanently retired. Readers see one complete map.
    with _REGISTRY_LOCK:
        NETWORKS.clear()
        NETWORKS.update(new_networks)


async def _preflight_network_generation(networks):
    for network in dict.fromkeys(networks):
        await network._preflight_guarded_mounts()  # pylint: disable=protected-access


def _close_network_generation(networks):
    _run_network_lifecycle(Network.aclose_all(networks))


def _run_network_lifecycle(operation):
    loop = get_loop()
    if loop:
        future = asyncio.run_coroutine_threadsafe(operation, loop)
        try:
            future.result(3)
        except BaseException:
            future.cancel()
            raise
    else:
        asyncio.run(operation)


@atexit.register
def done():
    """Close all HTTP client

    Avoid a warning at exit
    See https://github.com/encode/httpx/pull/2026

    Note: since Network.aclose has to be async, it is not possible to call this method on Network.__del__
    So Network.aclose is called here using atexit.register
    """
    with _INITIALIZE_LOCK:
        networks = list(dict.fromkeys(NETWORKS.values()))
        try:
            _close_network_generation(networks)
        finally:
            with _REGISTRY_LOCK:
                NETWORKS.clear()


NETWORKS[DEFAULT_NAME] = Network()

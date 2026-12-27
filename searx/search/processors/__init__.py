# SPDX-License-Identifier: AGPL-3.0-or-later
"""Implement request processors used by engine-types."""

__all__ = [
    "OfflineParamTypes",
    "OnlineCurrenciesParams",
    "OnlineDictParams",
    "OnlineParamTypes",
    "OnlineParams",
    "OnlineUrlSearchParams",
    "PROCESSORS",
    "ParamTypes",
    "RequestParams",
    "ProcessorType",
]

import typing as t

import os
import threading
from contextlib import contextmanager
from searx import logger
from searx import engines

from .abstract import EngineProcessor, RequestParams
from .offline import OfflineProcessor
from .online import OnlineProcessor, OnlineParams
from .online_dictionary import OnlineDictionaryProcessor, OnlineDictParams
from .online_currency import OnlineCurrencyProcessor, OnlineCurrenciesParams
from .online_url_search import OnlineUrlSearchProcessor, OnlineUrlSearchParams

logger = logger.getChild("search.processors")

ProcessorType = t.Literal[
    "offline",
    "online",
    "online_currency",
    "online_dictionary",
    "online_url_search",
]

OnlineParamTypes: t.TypeAlias = OnlineParams | OnlineDictParams | OnlineCurrenciesParams | OnlineUrlSearchParams
OfflineParamTypes: t.TypeAlias = RequestParams
ParamTypes: t.TypeAlias = OfflineParamTypes | OnlineParamTypes


class ProcessorMap(dict[str, EngineProcessor]):
    """Class to manage :py:obj:`EngineProcessor` instances in a key/value map
    (instances stored by *engine-name*)."""

    processor_types: dict[str, type[EngineProcessor]] = {
        OnlineProcessor.engine_type: OnlineProcessor,
        OfflineProcessor.engine_type: OfflineProcessor,
        OnlineDictionaryProcessor.engine_type: OnlineDictionaryProcessor,
        OnlineCurrencyProcessor.engine_type: OnlineCurrencyProcessor,
        OnlineUrlSearchProcessor.engine_type: OnlineUrlSearchProcessor,
    }

    def __init__(self):
        super().__init__()
        self._lock = threading.RLock()
        self._generation = object()
        self._binding = None
        self._aliases: dict[str, str] = {}
        self._active = 0

    @contextmanager
    def reload(self, protected):
        """Retire callbacks before preflight and publish only a complete generation."""
        with self._lock:
            if self._active:
                from wag_protection import ProtectionError  # pylint: disable=import-outside-toplevel

                raise ProtectionError('lock_busy')
            self._generation = object()
            if protected or self._binding is not None:
                self.clear()
            self._binding = None
            self._aliases = {}
            try:
                yield
            except BaseException:
                self._generation = object()
                self.clear()
                raise

    @staticmethod
    def binding(manifest):
        return (manifest['artifact_digest'], manifest['config_digest'], manifest['registry_digest'])

    def publish(self, manifest):
        """Called under the reload lock after synchronous protected init."""
        for entry in manifest['registry']:
            for alias in entry['aliases']:
                key = alias.replace('-', ' ').replace('_', ' ').lower()
                if self._aliases.setdefault(key, entry['engine']) != entry['engine']:
                    self._aliases[key] = ''  # Ambiguous selectors may never choose a default.
        self._binding = self.binding(manifest)

    def protected_alias(self, value):
        with self._lock:
            return self._aliases.get(value)

    @contextmanager
    def selection(self, manifest):
        """Pin the ready generation from parameter construction through dispatch."""
        with self._lock:
            current = {}
            pinned = self._binding == self.binding(manifest)
            if pinned:
                current = {name: proc for name, proc in self.items() if engines.engines.get(name) is proc.engine}
                self._active += 1
        try:
            yield current
        finally:
            with self._lock:
                if pinned:
                    self._active -= 1

    @contextmanager
    def use(self, processor):
        """Pin the network generation until the worker exits, including after timeout."""
        with self._lock:
            current = self._binding is not None and self.get(processor.engine.name) is processor
            if current:
                self._active += 1
        try:
            yield current
        finally:
            if current:
                with self._lock:
                    self._active -= 1

    def init(self, engine_list: list[dict[str, t.Any]]):
        """Initialize all engines and registers a processor for each engine."""

        generation = self._generation

        def register(processor, success):
            with self._lock:
                if generation is not self._generation:
                    return False
                return self.register_processor(processor, success)

        for eng_settings in engine_list:
            eng_name: str = eng_settings["name"]

            if eng_settings.get("inactive", False) is True:
                continue

            eng_obj = engines.engines.get(eng_name)
            if eng_obj is None:
                logger.warning("Engine of name '%s' does not exists.", eng_name)
                continue

            eng_type = getattr(eng_obj, "engine_type", "online")
            proc_cls = self.processor_types.get(eng_type)
            if proc_cls is None:
                logger.error("Engine of name '%s' is of unknown engine_type: %s", eng_name, eng_type)
                continue

            # initialize (and register) the engine
            eng_proc = proc_cls(eng_obj)
            eng_proc.initialize(register)

    def register_processor(self, eng_proc: EngineProcessor, eng_proc_ok: bool) -> bool:
        """Register the :py:obj:`EngineProcessor`.

        This method is usually passed as a callback to the initialization of the
        :py:obj:`EngineProcessor`.

        The value (true/false) passed in ``eng_proc_ok`` indicates whether the
        initialization of the :py:obj:`EngineProcessor` was successful; if this
        is not the case, the processor is not registered.
        """

        if eng_proc_ok:
            self[eng_proc.engine.name] = eng_proc
            # logger.debug("registered engine processor: %s", eng_proc.engine.name)
        else:
            logger.error(
                "(PID %s) %s: can't register engines processor (init engine failed)", os.getpid(), eng_proc.engine.name
            )

        return eng_proc_ok


PROCESSORS = ProcessorMap()
"""Global :py:obj:`ProcessorMap`.

:meta hide-value:
"""

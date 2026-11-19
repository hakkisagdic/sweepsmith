"""Provider protocol and dynamic pkgutil-based provider discovery."""

from __future__ import annotations

import importlib
import inspect
import pkgutil
from typing import Iterable, Protocol, runtime_checkable

from sweepsmith.model import Item, ScanContext


@runtime_checkable
class Provider(Protocol):
    """Protocol implemented by all scanner providers."""

    def scan(self, ctx: ScanContext) -> Iterable[Item]:
        """Yield or return discovered items for the given ScanContext."""


def _extract_provider(module: object) -> Provider | None:
    factory = getattr(module, "get_provider", None)
    if callable(factory):
        instance = factory()
        if isinstance(instance, Provider):
            return instance

    singleton = getattr(module, "PROVIDER", None)
    if isinstance(singleton, Provider):
        return singleton

    for _, obj in inspect.getmembers(module, inspect.isclass):
        if obj.__module__ != getattr(module, "__name__", None):
            continue
        if obj is Provider:
            continue
        if callable(getattr(obj, "scan", None)):
            return obj()  # type: ignore[return-value]
    return None


def discover_providers() -> list[Provider]:
    """Discover and instantiate provider modules in sweepsmith.providers."""
    providers: list[Provider] = []
    module_infos = sorted(pkgutil.iter_modules(__path__), key=lambda info: info.name)
    for info in module_infos:
        if info.name.startswith("_"):
            continue
        mod = importlib.import_module(f"{__name__}.{info.name}")
        provider = _extract_provider(mod)
        if provider is not None:
            providers.append(provider)
    return providers


__all__ = ["Provider", "discover_providers"]

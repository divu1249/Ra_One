from abc import ABC, abstractmethod
from dataclasses import dataclass, field
from typing import Any, Optional


@dataclass
class HardwareOperationResult:
    ok: bool
    output: str = ""
    error: str = ""
    metadata: dict[str, Any] = field(default_factory=dict)


class HardwareAdapter(ABC):
    """Abstract base class for hardware & external system adapters with fail-safe emergency stop."""

    name: str = "adapter"

    @abstractmethod
    def emergency_stop(self) -> dict[str, Any]:
        raise NotImplementedError


class AdapterRegistry:
    """Central registry of hardware/environment adapters supporting global emergency cut-off."""

    def __init__(self) -> None:
        self._adapters: dict[str, HardwareAdapter] = {}

    def register(self, adapter: HardwareAdapter) -> None:
        self._adapters[adapter.name] = adapter

    def get(self, name: str) -> Optional[HardwareAdapter]:
        return self._adapters.get(name)

    def list_adapters(self) -> list[str]:
        return list(self._adapters.keys())

    def emergency_stop_all(self) -> dict[str, Any]:
        results: dict[str, Any] = {}
        for name, adapter in self._adapters.items():
            try:
                results[name] = adapter.emergency_stop()
            except Exception as exc:
                results[name] = {"cutoff": False, "error": str(exc)}
        return {"stopped": list(results.keys()), "results": results}

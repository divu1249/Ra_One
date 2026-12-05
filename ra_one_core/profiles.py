import os
import shutil
import urllib.request
from dataclasses import asdict, dataclass
from typing import Any, Literal, Optional


ProfileName = Literal["lite", "standard", "performance", "offline", "headless"]


@dataclass(frozen=True)
class ComputeProfile:
    name: ProfileName
    max_concurrency: int
    prompt_token_budget: int
    max_iterations: int
    sandbox_memory_mb: int
    sandbox_timeout_seconds: int
    allow_local_llm: bool
    preferred_local_runtimes: tuple[str, ...]
    description: str


COMPUTE_PROFILES: dict[ProfileName, ComputeProfile] = {
    "lite": ComputeProfile(
        name="lite",
        max_concurrency=1,
        prompt_token_budget=2048,
        max_iterations=4,
        sandbox_memory_mb=256,
        sandbox_timeout_seconds=8,
        allow_local_llm=True,
        preferred_local_runtimes=("ollama", "llamacpp", "vllm"),
        description="Low-RAM / edge profile (1 worker, compact context, strict memory cap).",
    ),
    "standard": ComputeProfile(
        name="standard",
        max_concurrency=2,
        prompt_token_budget=6000,
        max_iterations=5,
        sandbox_memory_mb=512,
        sandbox_timeout_seconds=12,
        allow_local_llm=True,
        preferred_local_runtimes=("ollama", "llamacpp", "vllm"),
        description="Balanced workstation profile (2 workers, full verifier loop).",
    ),
    "performance": ComputeProfile(
        name="performance",
        max_concurrency=4,
        prompt_token_budget=16000,
        max_iterations=8,
        sandbox_memory_mb=1024,
        sandbox_timeout_seconds=25,
        allow_local_llm=True,
        preferred_local_runtimes=("vllm", "ollama", "llamacpp"),
        description="High-CPU/GPU profile (parallel tool/provider workers, deeper iteration cap).",
    ),
    "offline": ComputeProfile(
        name="offline",
        max_concurrency=1,
        prompt_token_budget=4096,
        max_iterations=5,
        sandbox_memory_mb=512,
        sandbox_timeout_seconds=15,
        allow_local_llm=True,
        preferred_local_runtimes=("ollama", "llamacpp", "vllm"),
        description="Air-gapped / local-SLM-first profile using strict egress & local runtimes.",
    ),
    "headless": ComputeProfile(
        name="headless",
        max_concurrency=2,
        prompt_token_budget=6000,
        max_iterations=6,
        sandbox_memory_mb=512,
        sandbox_timeout_seconds=15,
        allow_local_llm=True,
        preferred_local_runtimes=("ollama", "llamacpp", "vllm"),
        description="CLI/daemon unattended service profile without HUD/browser dependencies.",
    ),
}


@dataclass
class HardwareInventory:
    cpu_cores: int
    ram_total_mb: int
    ram_available_mb: int
    disk_free_gb: float
    gpu_available: bool
    gpu_name: str
    local_ollama_reachable: bool
    local_ollama_models: list[str]
    local_runtimes_found: list[str]
    network_configured_offline: bool
    headless_env: bool

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


def _read_meminfo_mb() -> tuple[int, int]:
    total_kb = 0
    avail_kb = 0
    try:
        with open("/proc/meminfo", "r", encoding="utf-8") as fh:
            for line in fh:
                if line.startswith("MemTotal:"):
                    total_kb = int(line.split()[1])
                elif line.startswith("MemAvailable:"):
                    avail_kb = int(line.split()[1])
    except Exception:
        return 0, 0
    return total_kb // 1024, (avail_kb or total_kb) // 1024


def _probe_ollama(endpoint: str = "http://127.0.0.1:11434", timeout_s: float = 0.3) -> tuple[bool, list[str]]:
    url = endpoint.rstrip("/") + "/api/tags"
    if not url.lower().startswith(("http://", "https://")):
        return False, []
    try:
        with urllib.request.urlopen(url, timeout=timeout_s) as resp:  # noqa: S310  # nosec B310 - scheme validated above
            if resp.status != 200:
                return False, []
            import json

            data = json.loads(resp.read().decode("utf-8", errors="replace"))
            models = [str(m.get("name", "")) for m in data.get("models", []) if isinstance(m, dict) and m.get("name")]
            return True, models[:10]
    except Exception:
        return False, []


def probe_hardware(workdir: str = ".", probe_local_ollama: bool = True) -> HardwareInventory:
    cpus = max(1, int(os.cpu_count() or 1))
    ram_total, ram_avail = _read_meminfo_mb()
    try:
        disk = shutil.disk_usage(os.path.abspath(workdir))
        disk_free_gb = round(disk.free / (1024 ** 3), 2)
    except Exception:
        disk_free_gb = 0.0

    gpu_available = os.path.exists("/dev/nvidia0") or bool(shutil.which("nvidia-smi"))
    gpu_name = "nvidia-gpu" if gpu_available else "none"

    runtimes = [rt for rt in ("ollama", "llama-server", "vllm") if shutil.which(rt)]
    ollama_url = os.getenv("OLLAMA_BASE_URL", "").strip() or os.getenv("LOCAL_LLM_URL", "").strip() or "http://127.0.0.1:11434"
    ollama_ok, ollama_models = _probe_ollama(ollama_url) if probe_local_ollama else (False, [])

    net_mode = os.getenv("RA_ONE_NET_MODE", "strict").strip().lower()
    headless = not bool(os.getenv("DISPLAY") or os.getenv("WAYLAND_DISPLAY"))

    return HardwareInventory(
        cpu_cores=cpus,
        ram_total_mb=ram_total,
        ram_available_mb=ram_avail,
        disk_free_gb=disk_free_gb,
        gpu_available=gpu_available,
        gpu_name=gpu_name,
        local_ollama_reachable=ollama_ok,
        local_ollama_models=ollama_models,
        local_runtimes_found=runtimes,
        network_configured_offline=(net_mode == "strict" and ollama_ok),
        headless_env=headless,
    )


def recommend_profile(
    hw: HardwareInventory,
    *,
    force_offline: bool = False,
    force_headless: bool = False,
) -> ComputeProfile:
    if force_offline:
        return COMPUTE_PROFILES["offline"]
    if hw.ram_total_mb > 0 and hw.ram_total_mb < 3072:
        return COMPUTE_PROFILES["lite"]
    if hw.gpu_available or (hw.cpu_cores >= 8 and hw.ram_total_mb >= 12288):
        return COMPUTE_PROFILES["performance"]
    if force_headless or (hw.headless_env and not os.getenv("GEMINI_API_KEY") and not os.getenv("GROQ_API_KEY")):
        return COMPUTE_PROFILES["headless"]
    return COMPUTE_PROFILES["standard"]


def get_active_profile(hw: Optional[HardwareInventory] = None) -> ComputeProfile:
    explicit = (os.getenv("RA_ONE_COMPUTE_PROFILE") or os.getenv("RA_ONE_PROFILE") or "").strip().lower()
    if explicit in COMPUTE_PROFILES:
        return COMPUTE_PROFILES[explicit]  # type: ignore[index]
    inv = hw or probe_hardware(probe_local_ollama=False)
    return recommend_profile(inv)


def profile_to_dict(profile: ComputeProfile) -> dict[str, Any]:
    return asdict(profile)

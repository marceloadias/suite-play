"""Optional GitHub Release notification, separate from the offline scanner."""

from __future__ import annotations

import json
import re
import time
from dataclasses import dataclass
from pathlib import Path
from typing import Callable
from urllib.error import HTTPError, URLError
from urllib.request import Request, urlopen

from suiteplay import __version__
from suiteplay.paths import get_user_data_dir


RELEASES_API = "https://api.github.com/repos/marceloadias/suite-play/releases/latest"
RELEASES_PAGE = "https://github.com/marceloadias/suite-play/releases/latest"
CHECK_INTERVAL_SECONDS = 24 * 60 * 60
_VERSION_RE = re.compile(r"^v?(\d+)\.(\d+)\.(\d+)(?:\.(\d+))?$")


@dataclass(frozen=True)
class UpdateStatus:
    state: str  # available | current | no_release | error
    current_version: str
    latest_version: str = ""
    detail: str = ""


def _version_parts(value: str) -> tuple[int, int, int, int] | None:
    match = _VERSION_RE.fullmatch(value.strip())
    if match is None:
        return None
    return tuple(int(part or "0") for part in match.groups())  # type: ignore[return-value]


def fetch_latest_release() -> str:
    request = Request(
        RELEASES_API,
        headers={"Accept": "application/vnd.github+json", "User-Agent": "suite-play-update-check"},
    )
    with urlopen(request, timeout=2) as response:
        payload = json.load(response)
    if not isinstance(payload, dict) or not isinstance(payload.get("tag_name"), str):
        raise ValueError("GitHub response did not contain a release tag")
    return payload["tag_name"]


def check_for_update(
    data_dir: Path | None = None,
    *,
    force: bool = False,
    fetch_latest: Callable[[], str] = fetch_latest_release,
    now: float | None = None,
) -> UpdateStatus:
    """Check at most once per day unless forced; never install or run downloaded code."""
    current_time = time.time() if now is None else now
    try:
        cache_path = get_user_data_dir(data_dir) / "update_check.json"
    except OSError as exc:
        return UpdateStatus("error", __version__, detail=f"Cannot access update-check cache: {exc}")
    cached: dict[str, object] = {}
    try:
        loaded = json.loads(cache_path.read_text(encoding="utf-8"))
        if isinstance(loaded, dict):
            cached = loaded
    except (OSError, ValueError):
        pass

    tag = ""
    try:
        checked_at = float(cached.get("checked_at", 0))
        cached_tag = cached.get("tag_name")
        if not force and 0 <= current_time - checked_at < CHECK_INTERVAL_SECONDS:
            if cached.get("state") == "no_release":
                return UpdateStatus("no_release", __version__, detail="No public stable GitHub Release is available yet.")
            if isinstance(cached_tag, str):
                tag = cached_tag
    except (TypeError, ValueError):
        pass

    if not tag:
        try:
            tag = fetch_latest()
        except HTTPError as exc:
            if exc.code == 404:
                try:
                    cache_path.write_text(
                        json.dumps({"checked_at": current_time, "state": "no_release"}), encoding="utf-8"
                    )
                except OSError:
                    pass
                return UpdateStatus("no_release", __version__, detail="No public stable GitHub Release is available yet.")
            return UpdateStatus("error", __version__, detail=f"GitHub returned HTTP {exc.code}.")
        except (URLError, OSError, ValueError, TimeoutError) as exc:
            return UpdateStatus("error", __version__, detail=f"Could not check GitHub: {exc}")
        try:
            cache_path.write_text(
                json.dumps({"checked_at": current_time, "state": "release", "tag_name": tag}), encoding="utf-8"
            )
        except OSError:
            pass

    current_parts = _version_parts(__version__)
    latest_parts = _version_parts(tag)
    if current_parts is None or latest_parts is None:
        return UpdateStatus("error", __version__, detail=f"Unrecognized release version: {tag}")
    state = "available" if latest_parts > current_parts else "current"
    return UpdateStatus(state, __version__, latest_version=tag)

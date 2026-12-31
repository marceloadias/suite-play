"""Release notices use a bounded GitHub check and never install software."""

from __future__ import annotations

from urllib.error import HTTPError

from suiteplay import __version__
from suiteplay.cli import main
from suiteplay.update_check import UpdateStatus, check_for_update


def test_new_release_is_cached_and_manual_check_refreshes(tmp_path) -> None:
    calls: list[str] = []

    def fetch() -> str:
        calls.append("fetch")
        return "v999.0.0"

    first = check_for_update(tmp_path, fetch_latest=fetch, now=100_000)
    second = check_for_update(tmp_path, fetch_latest=fetch, now=100_060)
    forced = check_for_update(tmp_path, force=True, fetch_latest=fetch, now=100_120)
    assert first == UpdateStatus("available", __version__, latest_version="v999.0.0")
    assert second == first and forced == first
    assert calls == ["fetch", "fetch"]


def test_no_release_is_cached_and_bad_tags_are_rejected(tmp_path) -> None:
    calls = 0

    def missing() -> str:
        nonlocal calls
        calls += 1
        raise HTTPError("https://example.invalid", 404, "Not Found", {}, None)

    assert check_for_update(tmp_path, fetch_latest=missing, now=100_000).state == "no_release"
    assert check_for_update(tmp_path, fetch_latest=missing, now=100_060).state == "no_release"
    assert calls == 1
    assert check_for_update(tmp_path, force=True, fetch_latest=lambda: "not-a-version", now=100_120).state == "error"


def test_update_check_cli_only_reports_available_version(tmp_path, monkeypatch, capsys) -> None:
    monkeypatch.setattr(
        "suiteplay.update_check.check_for_update",
        lambda *_args, **_kwargs: UpdateStatus("available", __version__, latest_version="v999.0.0"),
    )
    assert main(["--data-dir", str(tmp_path), "update", "check"]) == 0
    output = capsys.readouterr().out
    assert "v999.0.0 is available" in output
    assert "uv tool upgrade suite-play" in output

"""Sequential device selection and baseline safety."""

from __future__ import annotations

import json
from pathlib import Path

from suiteplay.cli import build_parser, cmd_scan, main
from suiteplay import paths
from suiteplay.models import ScanConfig
from suiteplay.rule_store import RuleStore
from suiteplay.scanner import SkillScanner


def test_downloads_dir_uses_xdg_setting_on_linux(tmp_path: Path, monkeypatch) -> None:
    monkeypatch.setattr(paths.sys, "platform", "linux")
    monkeypatch.setattr(Path, "home", lambda: tmp_path)
    config = tmp_path / ".config"
    config.mkdir()
    (config / "user-dirs.dirs").write_text('XDG_DOWNLOAD_DIR="$HOME/Meus Downloads"\n', encoding="utf-8")
    assert paths.get_downloads_dir() == tmp_path / "Meus Downloads"


def test_downloads_dir_defaults_to_home_on_macos(tmp_path: Path, monkeypatch) -> None:
    monkeypatch.setattr(paths.sys, "platform", "darwin")
    monkeypatch.setattr(Path, "home", lambda: tmp_path)
    assert paths.get_downloads_dir() == tmp_path / "Downloads"


def test_downloads_dir_defaults_to_home_on_windows(tmp_path: Path, monkeypatch) -> None:
    monkeypatch.setattr(paths.sys, "platform", "win32")
    monkeypatch.setattr(Path, "home", lambda: tmp_path)
    assert paths.get_downloads_dir() == tmp_path / "Downloads"


def test_report_destination_uses_downloads_for_relative_names(tmp_path: Path, monkeypatch) -> None:
    monkeypatch.setattr(paths, "get_downloads_dir", lambda: tmp_path / "Downloads")
    assert paths.resolve_downloads_file("", "report.csv") == tmp_path / "Downloads" / "report.csv"
    assert paths.resolve_downloads_file("report.json", "report.csv") == tmp_path / "Downloads" / "report.json"
    assert paths.resolve_downloads_file(str(tmp_path / "chosen.csv"), "report.csv") == tmp_path / "chosen.csv"


def test_selected_device_is_scanned_alone_and_does_not_unlock_baseline(tmp_path: Path, monkeypatch, capsys) -> None:
    first = tmp_path / "drive_a"
    second = tmp_path / "drive_b"
    first.mkdir()
    second.mkdir()
    (first / "one.md").write_text("Safe document", encoding="utf-8")
    (second / "two.md").write_text("Safe document", encoding="utf-8")
    monkeypatch.setattr("suiteplay.cli.get_system_scan_roots", lambda: [first, second])
    data = tmp_path / "data"
    progress = tmp_path / "progress.jsonl"

    assert main(["scan", "--list-devices"]) == 0
    listed = capsys.readouterr().out
    assert str(first) in listed and str(second) in listed

    prefix = ["--data-dir", str(data), "--progress-log", str(progress), "scan"]
    assert main(prefix + ["--full-system", "--device", "2", "--no-freeze"]) == 0
    assert not RuleStore(data_dir=data).is_full_os_baseline_completed()[0]
    events = [json.loads(line) for line in progress.read_text(encoding="utf-8").splitlines()]
    assert [event["device"] for event in events if event["event"] == "scan"] == [str(second)]
    assert events[-1]["event"] == "summary" and events[-1]["examined"] == 1

    reports = []
    args = build_parser().parse_args(prefix + ["--full-system", "--no-freeze"])
    assert cmd_scan(args, report_callback=reports.append, prompt_save_table=False) == 0
    assert reports[0].total_examined_count == 2
    assert reports[0].targets == [str(first), str(second)]
    assert RuleStore(data_dir=data).is_full_os_baseline_completed()[0]
    all_events = [json.loads(line) for line in progress.read_text(encoding="utf-8").splitlines()]
    assert [event["device"] for event in all_events if event["event"] == "scan"][-2:] == [str(first), str(second)]


def test_parent_device_does_not_rescan_nested_mount_root(tmp_path: Path) -> None:
    outer = tmp_path / "outer"
    inner = outer / "mounted"
    inner.mkdir(parents=True)
    (outer / "root.md").write_text("Safe", encoding="utf-8")
    (inner / "nested.md").write_text("Safe", encoding="utf-8")
    scanner = SkillScanner(config=ScanConfig(full_system_mode=True, separate_device_roots={str(outer), str(inner)}))
    assert [path.name for path, _, _ in scanner.discover_files([outer])] == ["root.md"]
    assert [path.name for path, _, _ in scanner.discover_files([inner])] == ["nested.md"]


def test_cancellation_between_devices_keeps_baseline_pending(tmp_path: Path, monkeypatch) -> None:
    first = tmp_path / "first"
    second = tmp_path / "second"
    first.mkdir()
    second.mkdir()
    (first / "one.md").write_text("Safe", encoding="utf-8")
    (second / "two.md").write_text("Safe", encoding="utf-8")
    monkeypatch.setattr("suiteplay.cli.get_system_scan_roots", lambda: [first, second])
    original_scan = SkillScanner.scan_targets
    visited: list[Path] = []

    def stop_after_first(self, targets, **kwargs):
        visited.append(Path(targets[0]))
        part = original_scan(self, targets, **kwargs)
        kwargs["cancel_event"].set()
        return part

    monkeypatch.setattr(SkillScanner, "scan_targets", stop_after_first)
    data = tmp_path / "data"
    reports = []
    args = build_parser().parse_args(["--data-dir", str(data), "scan", "--full-system", "--no-freeze"])
    assert cmd_scan(args, report_callback=reports.append, prompt_save_table=False) == 0
    assert visited == [first]
    assert reports[0].cancelled
    assert not RuleStore(data_dir=data).is_full_os_baseline_completed()[0]


def test_linux_mount_listing_includes_remote_and_excludes_virtual(monkeypatch) -> None:
    mountinfo = (
        "1 0 0:1 / / rw - ext4 /dev/root rw\n"
        "2 1 0:2 / /proc rw - proc proc rw\n"
        "3 1 0:3 / /mnt/ssh rw - fuse.sshfs user@host:/data rw\n"
    )
    original_read = Path.read_text
    original_is_dir = Path.is_dir
    monkeypatch.setattr(paths.sys, "platform", "linux")
    monkeypatch.setattr(
        Path, "read_text",
        lambda self, *args, **kwargs: mountinfo if self == Path("/proc/self/mountinfo") else original_read(self, *args, **kwargs),
    )
    monkeypatch.setattr(Path, "is_dir", lambda self: self == Path("/mnt/ssh") or original_is_dir(self))
    roots = paths.get_system_scan_roots()
    assert Path("/") in roots
    assert Path("/mnt/ssh") in roots
    assert Path("/proc") not in roots


def test_macos_mount_listing_includes_mounted_volumes(monkeypatch) -> None:
    remote = Path("/Volumes/Remote")
    original_iterdir = Path.iterdir
    original_is_dir = Path.is_dir
    original_is_mount = Path.is_mount
    monkeypatch.setattr(paths.sys, "platform", "darwin")
    monkeypatch.setattr(Path, "iterdir", lambda self: iter([remote]) if self == Path("/Volumes") else original_iterdir(self))
    monkeypatch.setattr(Path, "is_dir", lambda self: self == remote or original_is_dir(self))
    monkeypatch.setattr(Path, "is_mount", lambda self: self == remote or original_is_mount(self))
    assert remote in paths.get_system_scan_roots()


def test_windows_mount_listing_includes_drive_letters_and_folder_mounts(monkeypatch) -> None:
    drive = Path("C:\\")
    mounted = Path("C:\\Mounted\\")
    original_exists = Path.exists
    original_is_dir = Path.is_dir
    monkeypatch.setattr(paths.sys, "platform", "win32")
    monkeypatch.setattr(paths.os, "listdrives", lambda: [str(drive)])
    monkeypatch.setattr(paths.os, "listvolumes", lambda: ["volume-id"], raising=False)
    monkeypatch.setattr(paths.os, "listmounts", lambda _volume: [str(drive), str(mounted)], raising=False)
    monkeypatch.setattr(Path, "exists", lambda self: self == drive or original_exists(self))
    monkeypatch.setattr(Path, "is_dir", lambda self: self in {drive, mounted} or original_is_dir(self))
    roots = paths.get_system_scan_roots()
    assert roots.count(drive) == 1
    assert mounted in roots


def test_menu_can_choose_one_of_several_devices(tmp_path: Path, monkeypatch) -> None:
    first = tmp_path / "first"
    second = tmp_path / "second"
    first.mkdir()
    second.mkdir()
    (first / "one.md").write_text("Safe", encoding="utf-8")
    (second / "two.md").write_text("Safe", encoding="utf-8")
    monkeypatch.setattr("suiteplay.cli.get_system_scan_roots", lambda: [first, second])
    answers = iter(["/scan", "1", "2", "1", "y", "n", "n", "/exit"])
    monkeypatch.setattr("builtins.input", lambda _prompt="": next(answers))
    data = tmp_path / "data"
    progress = tmp_path / "progress.jsonl"
    assert main(["--data-dir", str(data), "--progress-log", str(progress), "menu"]) == 0
    assert not RuleStore(data_dir=data).is_full_os_baseline_completed()[0]
    events = [json.loads(line) for line in progress.read_text(encoding="utf-8").splitlines()]
    assert [event["device"] for event in events if event["event"] == "scan"] == [str(second)]

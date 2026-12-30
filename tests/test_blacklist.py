"""User-managed link blacklist and scanner integration."""

from pathlib import Path

from suiteplay.cli import main
from suiteplay.models import Category
from suiteplay.rule_store import RuleStore
from suiteplay.scanner import SkillScanner
from suiteplay.watcher import WatchManager


def test_blacklist_domain_blocks_cli_check_after_baseline(tmp_path: Path, capsys) -> None:
    data = tmp_path / "data"
    sample = tmp_path / "skill.md"
    sample.write_text("Download from https://blocked.example.invalid/a", encoding="utf-8")
    prefix = ["--data-dir", str(data)]
    assert main(prefix + ["blacklist", "add", "example.invalid"]) == 0
    assert main(prefix + ["blacklist", "check", str(sample)]) == 2
    store = RuleStore(data_dir=data)
    store.mark_full_os_baseline_completed()
    assert main(prefix + ["blacklist", "check", str(sample)]) == 1
    result = SkillScanner(rule_store=store).scan_file(sample)
    custom = [finding for finding in result.findings if finding.rule_id.startswith("USR-LNK-")]
    assert len(custom) == 1 and custom[0].category == Category.SUSPICIOUS_LINKS
    assert sample.exists(), "Blacklist checks must not move user files"
    assert main(prefix + ["blacklist", "remove", "example.invalid"]) == 0
    assert main(prefix + ["blacklist", "check", str(sample)]) == 0
    indicators = tmp_path / "links.txt"
    indicators.write_text("example.invalid\n", encoding="utf-8")
    assert main(prefix + ["blacklist", "import", str(indicators)]) == 0
    output = capsys.readouterr().out
    assert "Loading link list:" in output
    assert "Included links" in output and "Import complete: 1 included" in output
    assert main(prefix + ["blacklist", "check", str(sample)]) == 1


def test_large_blacklist_import_saves_once_and_reports_progress(tmp_path: Path, monkeypatch, capsys) -> None:
    store = RuleStore(data_dir=tmp_path / "data")
    source = tmp_path / "links.txt"
    source.write_text("\n".join(f"host{i:04d}.invalid" for i in range(300)), encoding="utf-8")
    saves = []
    original_save = store.save_custom_rules
    monkeypatch.setattr(store, "save_custom_rules", lambda rules: (saves.append(len(rules)), original_save(rules)))
    progress = []
    added, skipped, _ = store.import_rules_from_file(
        source, progress_callback=lambda done, total, count, ignored, indicator, accepted:
        progress.append((done, total, count, accepted)),
    )
    assert (added, skipped) == (300, 0)
    assert saves == [300]
    assert progress[0][:2] == (1, 300) and progress[-1][:3] == (300, 300, 300)
    assert len(store.get_all_rules()) >= 300

    assert main(["--data-dir", str(tmp_path / "cli-data"), "blacklist", "import", str(source)]) == 0
    output = capsys.readouterr().out
    assert "Loading links 100/300" in output and "Loading links 300/300" in output
    assert "Included links (showing 20 of 300)" in output

    store.custom_rules_file.write_text("{broken", encoding="utf-8")
    assert store.import_rules_from_file(source)[0] == 0
    assert store.custom_rules_file.read_text(encoding="utf-8") == "{broken"


def test_blacklist_url_is_exact_and_menu_can_add_it(tmp_path: Path, monkeypatch) -> None:
    data = tmp_path / "data"
    answers = iter(["/blacklist", "2", "https://blocked.invalid/path", "/exit"])
    monkeypatch.setattr("builtins.input", lambda _prompt="": next(answers))
    assert main(["--data-dir", str(data), "menu"]) == 0
    store = RuleStore(data_dir=data)
    assert len(store.load_custom_rules()) == 1
    sample = tmp_path / "links.md"
    sample.write_text("https://blocked.invalid/pathology\nhttps://blocked.invalid/path\n", encoding="utf-8")
    result = SkillScanner(rule_store=store).scan_file(sample)
    lines = [finding.line_number for finding in result.findings if finding.rule_id.startswith("USR-LNK-")]
    assert lines == [2]
    assert main(["--data-dir", str(data), "blacklist", "add", "https://root.invalid"]) == 0
    sample.write_text("https://root.invalid\nhttps://root.invalid/\nhttps://root.invalid/other\n", encoding="utf-8")
    result = SkillScanner(rule_store=store).scan_file(sample)
    root_lines = [finding.line_number for finding in result.findings if finding.rule_id.startswith("USR-LNK-")]
    assert root_lines == [1, 2]


def test_running_watcher_reloads_new_blacklist_entries(tmp_path: Path, monkeypatch) -> None:
    data = tmp_path / "data"
    target = tmp_path / "skills"
    target.mkdir()
    store = RuleStore(data_dir=data)
    store.mark_full_os_baseline_completed()
    monkeypatch.setattr("suiteplay.watcher.default_watch_paths", lambda: [])
    manager = WatchManager(store)
    assert manager.add_path(str(target))[0]
    sample = target / "new.md"
    calls = 0

    def advance(_seconds):
        nonlocal calls
        calls += 1
        if calls == 1:
            assert main(["--data-dir", str(data), "blacklist", "add", "blocked.invalid"]) == 0
            sample.write_text("https://blocked.invalid/skill", encoding="utf-8")
        if calls == 3:
            manager.stop_file.write_text("stop", encoding="ascii")

    monkeypatch.setattr("suiteplay.watcher.time.sleep", advance)
    found = []
    assert manager.run(interval=0.2, on_result=found.append) == 0
    assert len(found) == 1
    assert any(finding.rule_id.startswith("USR-LNK-") for finding in found[0].findings)
    assert '"event": "rules_reloaded"' in manager.events_file.read_text(encoding="utf-8")

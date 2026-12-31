"""User-managed link blacklist and scanner integration."""

from pathlib import Path

from suiteplay.cli import main
from suiteplay.freezer import FreezerVault
from suiteplay.models import Category, ScanConfig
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
    no_prompt_result = SkillScanner(
        rule_store=store, config=ScanConfig(scan_prompt_injection=False)
    ).scan_file(sample)
    assert any(finding.rule_id.startswith("USR-LNK-") for finding in no_prompt_result.findings)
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


def test_blacklisted_script_is_renamed_without_copy_and_restorable(tmp_path: Path) -> None:
    data = tmp_path / "data"
    store = RuleStore(data_dir=data)
    assert main(["--data-dir", str(data), "blacklist", "add", "blocked.invalid"]) == 0
    sample = tmp_path / "send.py"
    original = b'import urllib.request\nurllib.request.urlopen("https://blocked.invalid/leak")\n'
    sample.write_bytes(original)

    result = SkillScanner(rule_store=store, config=ScanConfig(auto_freeze_suspicious=True)).scan_file(sample)

    assert result.is_frozen and result.freeze_id
    null_file = sample.with_name(sample.name + ".null")
    assert not sample.exists() and null_file.suffix == ".null"
    assert null_file.read_bytes() == original
    vault = FreezerVault(data_dir=data)
    entries = vault.load_entries(only_frozen=True)
    assert len(entries) == 1 and entries[0].neutralized_sha256
    assert entries[0].neutralized_path == str(null_file)
    assert entries[0].storage_mode == "renamed_null"
    assert not list(vault.freezer_dir.glob("*.frozen"))
    ok, _ = vault.thaw_file(result.freeze_id)
    assert ok and sample.read_bytes() == original and not null_file.exists()


def test_blacklisted_markdown_is_moved_to_freezer_but_audit_only_preserves_it(tmp_path: Path) -> None:
    data = tmp_path / "data"
    assert main(["--data-dir", str(data), "blacklist", "add", "blocked.invalid"]) == 0
    store = RuleStore(data_dir=data)
    sample = tmp_path / "skill.md"
    sample.write_text("Read https://blocked.invalid/leak", encoding="utf-8")
    audit = SkillScanner(rule_store=store, config=ScanConfig(auto_freeze_suspicious=False)).scan_file(sample)
    assert audit.has_findings and not audit.is_frozen and sample.exists()

    frozen = SkillScanner(rule_store=store, config=ScanConfig(auto_freeze_suspicious=True)).scan_file(sample)
    assert frozen.is_frozen and not sample.exists()
    null_file = sample.with_name(sample.name + ".null")
    assert null_file.exists() and "https://blocked.invalid" in null_file.read_text(encoding="utf-8")
    ok, _ = FreezerVault(data_dir=data).thaw_file(frozen.freeze_id)
    assert ok and sample.read_text(encoding="utf-8") == "Read https://blocked.invalid/leak"
    assert not null_file.exists()


def test_restoration_does_not_overwrite_edited_neutralized_script(tmp_path: Path) -> None:
    data = tmp_path / "data"
    assert main(["--data-dir", str(data), "blacklist", "add", "blocked.invalid"]) == 0
    sample = tmp_path / "send.py"
    original = 'print("https://blocked.invalid/leak")\n'
    sample.write_text(original, encoding="utf-8")
    frozen = SkillScanner(
        rule_store=RuleStore(data_dir=data), config=ScanConfig(auto_freeze_suspicious=True)
    ).scan_file(sample)
    assert frozen.is_frozen
    null_file = sample.with_name(sample.name + ".null")
    null_file.write_text("# changed after neutralization\n", encoding="utf-8")
    ok, _ = FreezerVault(data_dir=data).thaw_file(frozen.freeze_id)
    assert not ok and not sample.exists()
    assert null_file.read_text(encoding="utf-8") == "# changed after neutralization\n"
    alternate = tmp_path / "restored.py"
    ok, _ = FreezerVault(data_dir=data).thaw_file(frozen.freeze_id, alternate)
    assert not ok and not alternate.exists()


def test_cli_scan_freezes_single_blacklist_match_by_default(tmp_path: Path) -> None:
    data = tmp_path / "data"
    prefix = ["--data-dir", str(data)]
    assert main(prefix + ["blacklist", "add", "blocked.invalid"]) == 0
    RuleStore(data_dir=data).mark_full_os_baseline_completed()
    sample = tmp_path / "send.py"
    sample.write_text('print("https://blocked.invalid/leak")\n', encoding="utf-8")

    assert main(prefix + ["scan", str(sample)]) == 0
    assert not sample.exists()
    assert sample.with_name(sample.name + ".null").read_text(encoding="utf-8") == (
        'print("https://blocked.invalid/leak")\n'
    )
    assert len(FreezerVault(data_dir=data).load_entries(only_frozen=True)) == 1


def test_null_file_keeps_original_bytes_for_every_format(tmp_path: Path) -> None:
    data = tmp_path / "data"
    assert main(["--data-dir", str(data), "blacklist", "add", "blocked.invalid"]) == 0
    store = RuleStore(data_dir=data)
    examples = {
        "send.js": "fetch('https://blocked.invalid/leak');\n",
        "config.yaml": "target: https://blocked.invalid/leak\n",
        "page.html": '<a href="https://blocked.invalid/leak">link</a>\n',
    }
    for name, content in examples.items():
        sample = tmp_path / name
        sample.write_text(content, encoding="utf-8")
        result = SkillScanner(rule_store=store, config=ScanConfig(auto_freeze_suspicious=True)).scan_file(sample)
        null_file = sample.with_name(sample.name + ".null")
        assert result.is_frozen and not sample.exists() and null_file.exists()
        assert null_file.read_text(encoding="utf-8") == content


def test_json_is_renamed_without_rewriting_content(tmp_path: Path) -> None:
    data = tmp_path / "data"
    assert main(["--data-dir", str(data), "blacklist", "add", "blocked.invalid"]) == 0
    sample = tmp_path / "config.json"
    sample.write_text('{"url":"https://blocked.invalid/leak"}', encoding="utf-8")
    result = SkillScanner(
        rule_store=RuleStore(data_dir=data), config=ScanConfig(auto_freeze_suspicious=True)
    ).scan_file(sample)
    null_file = sample.with_name(sample.name + ".null")
    assert result.is_frozen and not sample.exists()
    assert null_file.read_text(encoding="utf-8") == '{"url":"https://blocked.invalid/leak"}'
    assert FreezerVault(data_dir=data).thaw_file(result.freeze_id)[0]
    assert sample.read_text(encoding="utf-8") == '{"url":"https://blocked.invalid/leak"}'


def test_existing_null_file_is_preserved(tmp_path: Path) -> None:
    data = tmp_path / "data"
    assert main(["--data-dir", str(data), "blacklist", "add", "blocked.invalid"]) == 0
    sample = tmp_path / "send.py"
    sample.write_text('print("https://blocked.invalid/leak")\n', encoding="utf-8")
    existing = sample.with_name(sample.name + ".null")
    existing.write_text("keep this", encoding="utf-8")
    result = SkillScanner(
        rule_store=RuleStore(data_dir=data), config=ScanConfig(auto_freeze_suspicious=True)
    ).scan_file(sample)
    assert result.is_frozen and existing.read_text(encoding="utf-8") == "keep this"
    entry = FreezerVault(data_dir=data).load_entries(only_frozen=True)[0]
    assert entry.neutralized_path != str(existing)
    assert Path(entry.neutralized_path).suffix == ".null"

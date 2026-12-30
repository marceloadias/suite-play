"""Verify that the supplied campaign indexes remain usable as local indicators."""

from __future__ import annotations

import csv
import hashlib
from pathlib import Path

from suiteplay.rule_store import RuleStore
from suiteplay.scanner import SkillScanner


INTEL_DIR = Path(__file__).resolve().parents[1] / "threat-intel"


def test_campaign_indexes_import_without_network(tmp_path: Path) -> None:
    snapshots = {
        "leaderboardcoup-skills-sh-campaign-github-kit-skills.csv":
            "811786ac25aa4a38f6969e5b161f80e3cf244d2351f1e95c2e507563e03ae289",
        "leaderboardcoup-skills-sh-campaign-windows-infostealer-campaign-skills.csv":
            "92a1388bf989743b7a282b5a1ef117684aa9a741a694a2450e6f02702390e35e",
    }
    for name, expected_hash in snapshots.items():
        assert hashlib.sha256((INTEL_DIR / name).read_bytes()).hexdigest() == expected_hash

    host_index = INTEL_DIR / "leaderboardcoup-windows-infostealer-hosts.csv"
    repo_index = INTEL_DIR / "leaderboardcoup-github-repository-links.csv"
    with host_index.open(encoding="utf-8", newline="") as stream:
        hosts = list(csv.DictReader(stream))
    with repo_index.open(encoding="utf-8", newline="") as stream:
        repos = list(csv.DictReader(stream))
    assert len(hosts) == 32
    assert len(repos) == 488
    assert sum(int(item["source_url_rows"]) for item in hosts) == 3777
    assert sum(int(item["skill_rows"]) for item in repos) == 6247

    store = RuleStore(data_dir=tmp_path / "data")
    assert store.import_rules_from_file(host_index)[:2] == (32, 0)
    assert store.import_rules_from_file(repo_index)[:2] == (488, 0)
    sample = tmp_path / "sample.md"
    sample.write_text(f"https://{hosts[0]['domain']}/example\n", encoding="utf-8")
    result = SkillScanner(rule_store=store).scan_file(sample)
    assert any(f.rule_id.startswith("USR-LNK-") for f in result.findings)

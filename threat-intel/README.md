# LeaderboardCoup campaign indicators

These CSV files were supplied locally for the Suite Play project and added on 2026-12-30. They are **indicators for review**, not an independent finding that every repository, host, skill, or URL is currently malicious. No URL or repository was visited while preparing this snapshot. The scanner does not load these files automatically.

## Source snapshots

| File | Contents | SHA-256 of the supplied file |
| --- | --- | --- |
| `leaderboardcoup-skills-sh-campaign-github-kit-skills.csv` | 6,247 skill rows, 488 repository slugs | `811786ac25aa4a38f6969e5b161f80e3cf244d2351f1e95c2e507563e03ae289` |
| `leaderboardcoup-skills-sh-campaign-windows-infostealer-campaign-skills.csv` | 3,778 rows, including 3,777 nonempty URLs | `92a1388bf989743b7a282b5a1ef117684aa9a741a694a2450e6f02702390e35e` |

The source snapshots are copied byte for byte. The GitHub file has 349 repository slugs marked `helper confirmed` and 139 marked `repo not found (404) when checked`. Those status values are statements from the supplied CSV, not a fresh GitHub check. A missing repository can later be created by a different owner, so a historical 404 is not proof of current malicious activity.

The Windows infostealer file has 33 distinct `host` values. One row has no URL or digest; the other 3,777 URLs have a valid HTTP(S) scheme and a host matching their `host` field. The URL and digest fields are preserved exactly as supplied.

## Derived indexes

| File | Purpose |
| --- | --- |
| `leaderboardcoup-github-repository-links.csv` | 488 canonical `https://github.com/OWNER/REPO` links derived from the supplied repository slugs, with source status and skill row count |
| `leaderboardcoup-windows-infostealer-hosts.csv` | 32 hosts with at least one nonempty URL, with a count of source URL rows |

No branch, skill file path, or missing URL was reconstructed. The one host that appears only on the blank URL row is absent from the host index.

The host index is importable with `suiteplay blacklist import threat-intel/leaderboardcoup-windows-infostealer-hosts.csv`. Importing it adds host-wide indicators, which can also flag unrelated paths on the same host. Review matches before taking action. The full URL snapshot is also CSV importable, but it contains thousands of individual indicators; the current rule matcher is not optimized for loading that many rules during a full system scan. Repository links are exact URL indicators and do not automatically match every path inside a repository.

Keep these files as data. Do not execute or download content from the listed destinations to validate a match.

# Packaging and Releases

Suite Play Scanner is an independent project created by **Marcelo A Dias (Marcelo Augusto Dias)**. Project credit: **suiteplay.app**. This guide describes local builds for Windows, Linux, and macOS. Building does not publish or deploy anything automatically.

## Build on each target system

The release script uses PyInstaller in directory mode without UPX. Build separately on each target operating system.

### Windows PowerShell

```powershell
py -3 -m venv .venv
.\.venv\Scripts\python.exe -m pip install -e ".[dev]"
.\.venv\Scripts\python.exe scripts\build_release.py
```

The expected archive is `dist\suiteplay-windows-amd64.zip`.

### Linux

```bash
python3 -m venv .venv
./.venv/bin/python -m pip install -e '.[dev]'
./.venv/bin/python scripts/build_release.py
```

The expected archive is `dist/suiteplay-linux-x86_64.tar.gz` on an x86_64 build host.

### macOS

```bash
python3 -m venv .venv
./.venv/bin/python -m pip install -e '.[dev]'
./.venv/bin/python scripts/build_release.py
```

The archive name reflects the build machine's architecture, such as `dist/suiteplay-darwin-arm64.tar.gz`.

If pip is unavailable in a virtual environment, use the uv installation instructions in [README](../README.md).

## Verify artifacts

Run the tests and `scripts/verify_security_hygiene.py` before building. Inspect the output of `git status` for temporary or sensitive files. The build script writes `dist/SHA256SUMS.txt`; compare it with the generated archives and test each package on its target system.

```powershell
Get-FileHash .\dist\suiteplay-windows-amd64.zip -Algorithm SHA256
```

```bash
shasum -a 256 dist/suiteplay-linux-x86_64.tar.gz
```

Signing and notarization may be needed for distribution on some platforms. Follow current platform vendor documentation and verify the final signed artifact again.

## Publish a release

1. Update the version in `pyproject.toml` and `src/suiteplay/__init__.py`.
2. Confirm tests, source safety checks, and platform artifact checks pass.
3. Create an annotated Git tag and push it when the release is ready.
4. Create a GitHub Release for that tag and attach the Windows, Linux, and macOS archives plus `SHA256SUMS.txt`.
5. Make the release artifacts and checksums available through **suiteplay.app**, preferably with direct links to the official GitHub Release.

CLI update notices compare the installed version with the latest published stable GitHub Release. Pushing code or a tag alone does not produce an in-app notice. After publishing, verify with `suiteplay update check` on a machine running the previous version. The notice does not install the release.

Do not state that signing or a clean local antivirus scan guarantees acceptance on every user's device. Give users the checksum and a way to install from readable Python source if they prefer.

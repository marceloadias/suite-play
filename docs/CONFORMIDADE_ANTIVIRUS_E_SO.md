# Antivirus and Operating System Compatibility

Suite Play Scanner is designed for transparent, local file inspection on Windows, Linux, and macOS. No architecture or packaging choice can guarantee that an antivirus product will accept every release. Validate each built artifact on its target operating system before publishing it.

## Scanner behavior

- The scanner reads eligible files as data. It does not run the content it scans or follow URLs found inside files.
- Built in rules are declarative patterns. They identify indicators for review; they do not confirm an infection.
- Files selected for freezing are copied to a local freezer, verified by SHA-256, and removed from the original location only after the copy and index are saved. Restoration verifies the hash and does not overwrite an existing file.
- Operating system directories, Suite Play code, and its local data directory are protected from freezing.
- Network access is not part of a scan. Installing dependencies or opening the donation page are separate, user initiated actions.

Run the source safety check before building:

```text
python scripts/verify_security_hygiene.py
```

The check includes a self scan of `src/suiteplay/` and expects no findings. It does not replace a full antivirus scan of a release artifact.

## Packaging

The release script uses a directory based PyInstaller bundle without UPX compression. Keeping the bundled files visible simplifies inspection. The generated package still needs testing on Windows, Linux, or macOS as appropriate.

```text
python scripts/build_release.py
```

Prefer a readable Python installation when a standalone package is unnecessary. A wheel avoids a separate executable bootloader, but it does not guarantee antivirus approval.

## Release checks

1. Run the project tests and source safety check.
2. Build on each target operating system.
3. Scan the generated archive and executable with the target system's security tools.
4. Record and publish SHA-256 checksums for the exact artifacts being released.
5. Investigate any antivirus or operating system warning before shipping. Do not tell users to disable protection.
6. If appropriate, sign and notarize platform artifacts using the publisher's own credentials and follow the platform vendor's current instructions.

Example hash checks:

```powershell
Get-FileHash .\dist\suiteplay-windows-amd64.zip -Algorithm SHA256
```

```bash
shasum -a 256 dist/suiteplay-linux-x86_64.tar.gz
```

The repository's `examples/` directory contains demonstration inputs and is not intended to ship inside the installed Python package.

# Mac Sweep 1.1

A local disk cleaner with a browser interface, packaged as one self-contained app. Python is bundled, so you need no Python, Homebrew, Xcode, or developer tools. Runs on macOS 11+ (Intel and Apple Silicon).

## Install

**One command** in Terminal — it downloads the latest release, verifies the SHA-256 checksum, and installs to `/Applications`:

```sh
curl -fsSL https://raw.githubusercontent.com/Shrey327/MacSweep/main/install.sh | bash
```

**Or install manually:** download `MacSweep-1.1.0-universal.zip` from the [latest release](https://github.com/Shrey327/MacSweep/releases/latest), unzip it, drag **Mac Sweep.app** into Applications (or your own Applications folder), and open it. Use its power button to stop the app after scanning or cleaning finishes. Opening the app again reconnects to its existing session.

The installer clears macOS's download quarantine for the ad hoc signed build. For a manual download, right-click the app and choose **Open**, or use **System Settings > Privacy & Security > Open Anyway** (Security & Privacy on older macOS). Do not disable Gatekeeper. The build is **not Developer ID signed or notarized**; managed Macs may prohibit opening unnotarized software. Only run builds whose checksum you trust.

Customize the install with `MACSWEEP_INSTALL_DIR` (default `/Applications`) and `MACSWEEP_VERSION` (default `latest`, e.g. `v1.1.0`). Review [install.sh](install.sh) before piping it to bash.

## Compatibility

Targets **macOS 11 Big Sur and later**, Intel (`x86_64`) and Apple Silicon (`arm64`) in the same app. Use an up-to-date Safari, Chrome, or Firefox. Runtime binaries and the native launcher are universal; build checks verify their architectures and signatures. This is a deployment target, not a claim of testing every OS release. Older macOS versions are not supported.

Some folders require permission in **System Settings > Privacy & Security > Files and Folders** or **Full Disk Access** for **Mac Sweep**. When running from source, grant permission to your terminal instead. Inaccessible folders can be skipped, so results are not a complete inventory. Optional developer-tool and Docker results are available only when those tools are installed; macOS itself manages system data.

## Cleanup safety

- Nothing is cleaned automatically. Review the selected items and warnings first. “Safe” means normally regenerable, not guaranteed disposable for every workflow.
- Files go to Trash by default. Apps, personal downloads, large personal folders, and worktrees always go to Trash. Restore by dragging the item out of Trash in Finder; **Put Back is unavailable** because Mac Sweep moves files directly. If the name is already present, the new item receives a unique prefix. Trash still uses disk space until you empty it in Finder.
- Unchecking the Trash option permanently removes eligible files. This cannot be undone. Keep backups. Docker cleanup is also permanent; running containers are refused, and volumes can contain databases or uploads.
- Trash and Time Machine snapshots are reviewed through macOS rather than bulk deleted by this app. No administrator password is requested.
- Protected home folders, Apple data, photo libraries, the running app/runtime, and paths outside your home (except top-level applications) are blocked. Narrow exceptions permit app caches.
- Cleanup rechecks file identity and pins the parent directory; recursive deletion avoids following symlinks. Replaced or unavailable items require a rescan. Permission errors are reported without changing folder permissions. Moves to Trash across filesystems are refused; use Finder for those items.
- Scans and cleanup are serialized. A second cleanup/rescan/quit request cannot interrupt a cleanup already in progress. A partially failed group may have some files already removed; inspect it and rescan before trying again.

The service listens on `127.0.0.1` only. API requests require a random per-launch token, supplied to your browser in a URL fragment and kept in that tab's session storage. It is not served to unauthenticated page requests. The session file has owner-only permissions. Cross-origin requests and framing are blocked. Mac Sweep sends no telemetry or file data to an external service. Commands you explicitly request, such as opening Docker, retain their own behavior.

## Build and validate

On a Mac with Python 3.11+ and Xcode Command Line Tools:

```sh
python3 -B tests/test_server.py
./build_app.sh
```

The build downloads the official [Python 3.14.10 universal installer](https://www.python.org/downloads/release/python-31410/), verifies its pinned SHA-256 checksum, extracts it without installing anything globally, relocates its libraries into the app, compiles the universal launcher with an 11.0 deployment target, runs safety/API tests using the bundled interpreter, verifies code signatures, and creates the app, ZIP, checksum file, and these instructions in `dist/`. It does not replace an installed app. `.build/` holds temporary build/download files. Python's license remains in the bundled standard library.

Publishing a release is automated: push a `v*` tag (or run the **Build and publish release** workflow manually) and [release.yml](.github/workflows/release.yml) builds the universal app on a macOS runner, verifies the checksum, and attaches the ZIP and checksum file to that release. The install script then picks it up automatically.

Check the shared archive with:

```sh
cd dist
shasum -a 256 -c SHA256SUMS.txt
```

For [Apple's trusted distribution process](https://developer.apple.com/documentation/security/notarizing-macos-software-before-distribution), use your own Developer ID Application identity and an existing notarytool keychain profile:

```sh
MACSWEEP_SIGN_IDENTITY='Developer ID Application: Your Name (TEAMID)' ./build_app.sh
xcrun notarytool submit dist/MacSweep-1.1.0-universal.zip --keychain-profile MacSweep --wait
# Continue only after the submission is Accepted.
xcrun stapler staple 'dist/Mac Sweep.app'
ditto -c -k --sequesterRsrc --keepParent 'dist/Mac Sweep.app' dist/MacSweep-1.1.0-universal.zip
cd dist
shasum -a 256 MacSweep-1.1.0-universal.zip > SHA256SUMS.txt
```

Developer ID signing and notarization need Apple credentials and were not performed for the ad hoc build. Test a quarantined downloaded copy on both architectures and the oldest supported macOS before a public release.

## From source and troubleshooting

Run `python3 server.py` with Python 3.11+. It opens the authenticated browser URL automatically; a bare localhost URL is not authenticated. Stop with the power button or Ctrl+C. No third-party Python packages are used.

- `MACSWEEP_PORT`: preferred port, default 8765; tries the next 19 ports if occupied. `0` chooses a free port.
- `MACSWEEP_HOME`: alternate scan home, for testing.
- `MACSWEEP_NO_BROWSER=1`: suppress browser launch.
- App log: `~/Library/Logs/MacSweep.log`, limited to roughly 2 MB between launches.
- Session lock: `~/Library/Application Support/MacSweep/server.lock`; reopening the app reuses the session. A stopped process does not leave a locked session.

Source: `server.py` (scanner, safety, API), `ui.html` (interface), `app/Launcher.m` and `app/Info.plist` (native app), `tools/build.py` (packaging), `tests/test_server.py` (disposable-file safety/API checks).

#!/usr/bin/env python3
"""Mac Sweep - a local disk cleaner with a web UI.

Runs a tiny server on 127.0.0.1 only, scans your home folder for caches,
AI model downloads, project build junk, Docker data, logs and big downloads,
and deletes only what you select in the UI.

Standard library only. Python 3.11+ (the app bundles Python).
"""
import copy
import ctypes
import errno
import fcntl
import json
import os
import re
import secrets
import shutil
import stat
import subprocess
import sys
import threading
import time
import webbrowser
import socket
import socketserver
from concurrent.futures import ThreadPoolExecutor
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import urlparse

HOME = os.path.realpath(os.environ.get("MACSWEEP_HOME") or os.path.expanduser("~"))
HERE = os.path.dirname(os.path.abspath(__file__))
TOKEN = secrets.token_hex(16)
NONCE = secrets.token_hex(16)
MIN_SIZE = 1024 * 1024  # hide items under 1 MB
DAY = 86400

# --------------------------------------------------------------------------
# Safety rules
# --------------------------------------------------------------------------

# Never touch anything at or under these (relative to HOME).
PROTECTED = [
    "Library/Keychains", "Library/Mail", "Library/Messages", "Library/Photos",
    "Library/Mobile Documents", "Library/CloudStorage", "Library/Containers",
    "Library/Group Containers", "Library/Preferences", "Library/Accounts",
    "Library/Calendars", "Library/Safari", "Library/Cookies", "Library/Passes",
    "Library/HomeKit", "Library/Biome", "Library/IdentityServices",
    "Library/Application Support", "Library/Fonts", "Library/LaunchAgents",
    "Library/Sharing", "Library/Suggestions", "Library/Metadata",
    "Library/Daemon Containers", "Library/Reminders", "Library/Contacts",
    ".ssh", ".gnupg", ".aws", ".kube", ".docker", ".config", ".zshrc",
    ".bash_profile", ".gitconfig",
]
# These folders themselves can never be removed (only things inside them).
NEVER_REMOVE_ITSELF = [
    "", "Library", "Library/Caches", "Library/Logs", "Documents", "Desktop",
    "Downloads", "Pictures", "Movies", "Music", "Applications", "Public",
    ".cache", ".npm", ".Trash", ".cache/huggingface", ".cache/huggingface/hub",
]
PROTECTED_ABS = [os.path.join(HOME, p) for p in PROTECTED]
NEVER_ABS = set(os.path.normpath(os.path.join(HOME, p)) for p in NEVER_REMOVE_ITSELF)


# Narrow exceptions inside otherwise-protected folders (relative to HOME).
CACHE_LEAF = r"(?:Cache|Caches|CachedData|Code Cache|GPUCache|DawnCache|DawnGraphiteCache|DawnWebGPUCache|CachedExtensionVSIXs|ShaderCache|GrShaderCache|Service Worker/CacheStorage|Crashpad/completed)"
ALLOWED_INSIDE_PROTECTED = [
    re.compile(r"^Library/Containers/(?!com\.apple\.)[^/]+/Data/Library/Caches/[^/]+$"),
    re.compile(r"^Library/Group Containers/(?!group\.com\.apple\.)[^/]+/Library/Caches/[^/]+$"),
    re.compile(r"^Library/Application Support/(?!com\.apple\.|MobileSync)(?:[^/]+/){1,3}" + CACHE_LEAF + r"$"),
]
CACHE_DIR_NAMES = {"Cache", "Caches", "CachedData", "Code Cache", "GPUCache", "DawnCache", "DawnGraphiteCache",
                   "DawnWebGPUCache", "CachedExtensionVSIXs", "ShaderCache", "GrShaderCache"}
APP_BUNDLE = re.compile(r"^/Applications/[^/]+\.app$")
NEVER_APPS = {"Mac Sweep.app", "Safari.app"}


def is_path_allowed(path):
    """True if the path is somewhere we are willing to delete."""
    if not path or not os.path.isabs(path):
        return False
    norm = os.path.normpath(path)
    parent_real = os.path.realpath(os.path.dirname(norm))
    real = os.path.join(parent_real, os.path.basename(norm))
    if any(active == real or active.startswith(real + os.sep)
           for active in (HERE, os.path.realpath(sys.executable))):
        return False
    folded = real.casefold()
    if folded in {p.casefold() for p in NEVER_ABS}:
        return False
    parts = folded.split(os.sep)
    if any(p.startswith("com.apple.") or p.endswith(".photoslibrary") or
           p in {a.casefold() for a in NEVER_APPS} for p in parts):
        return False
    if APP_BUNDLE.fullmatch(real):
        return True  # an installed app (always moved to the Trash)
    if not (real.startswith(HOME + os.sep)):
        return False
    rel = real[len(HOME) + 1:]
    if any(rx.fullmatch(rel) for rx in ALLOWED_INSIDE_PROTECTED):
        return True
    for p in PROTECTED_ABS:
        if folded == p.casefold() or folded.startswith(p.casefold() + os.sep):
            return False
    return True


def path_identity(path):
    s = os.lstat(path)
    parent = os.path.realpath(os.path.dirname(path))
    ps = os.stat(parent)
    return (parent, ps.st_dev, ps.st_ino, s.st_dev, s.st_ino,
            s.st_mode, s.st_mtime_ns)


def tilde(path):
    if path == HOME:
        return "~"
    if path.startswith(HOME + os.sep):
        return "~/" + path[len(HOME) + 1:]
    return path


# --------------------------------------------------------------------------
# Size helpers
# --------------------------------------------------------------------------

def disk_size(path):
    """Actual bytes on disk (handles sparse files), not following symlinks."""
    total = 0
    try:
        st = os.lstat(path)
    except OSError:
        return 0
    if not stat.S_ISDIR(st.st_mode):
        return getattr(st, "st_blocks", 0) * 512 or st.st_size
    stack = [path]
    while stack:
        d = stack.pop()
        try:
            with os.scandir(d) as it:
                for e in it:
                    try:
                        s = e.stat(follow_symlinks=False)
                    except OSError:
                        continue
                    if stat.S_ISDIR(s.st_mode):
                        stack.append(e.path)
                    else:
                        total += getattr(s, "st_blocks", 0) * 512 or s.st_size
        except OSError:
            continue
    return total


def newest_mtime(path, depth=1):
    """Most recent modification time of a folder's direct contents."""
    best = 0
    try:
        if depth == 0 or not os.path.isdir(path):
            return os.lstat(path).st_mtime
        if depth > 0:
            with os.scandir(path) as it:
                for e in it:
                    if e.name in JUNK_NAMES or e.name in (".git", ".DS_Store", ".claude", ".idea", ".vscode"):
                        continue
                    try:
                        best = max(best, e.stat(follow_symlinks=False).st_mtime)
                    except OSError:
                        pass
    except OSError:
        pass
    return best


def human(n):
    for unit in ("B", "KB", "MB", "GB", "TB"):
        if abs(n) < 1000 or unit == "TB":
            return ("%.0f %s" if unit in ("B", "KB") else "%.1f %s") % (n, unit)
        n /= 1000.0


def readable(path):
    return os.access(path, os.R_OK | os.X_OK)


def days_ago(ts):
    if not ts:
        return None
    return max(0, int((time.time() - ts) / DAY))


# --------------------------------------------------------------------------
# Running apps
# --------------------------------------------------------------------------

def running_processes():
    try:
        out = subprocess.run(["ps", "-axo", "comm="], capture_output=True, text=True, timeout=5).stdout
        return [l.strip().lower() for l in out.splitlines() if l.strip()]
    except Exception:
        return []


def app_running(names, procs):
    for n in names:
        n = n.lower()
        if len(n) < 3:
            continue
        for p in procs:
            base = p.rsplit("/", 1)[-1]
            if n == base or ("/" + n + ".app/") in p or (n in base and len(n) > 4):
                return True
    return False


# --------------------------------------------------------------------------
# Scanner
# --------------------------------------------------------------------------

CACHE_NAMES = {
    "Google": ("Google Chrome cache", ["Google Chrome"]),
    "BraveSoftware": ("Brave Browser cache", ["Brave Browser"]),
    "Firefox": ("Firefox cache", ["firefox"]),
    "Mozilla": ("Firefox cache", ["firefox"]),
    "com.microsoft.edgemac": ("Microsoft Edge cache", ["Microsoft Edge"]),
    "Homebrew": ("Homebrew downloads", []),
    "pip": ("pip package cache", []),
    "pypoetry": ("Poetry package cache", []),
    "Yarn": ("Yarn package cache", []),
    "node-gyp": ("node-gyp headers", []),
    "typescript": ("TypeScript cache", []),
    "virtualenv": ("virtualenv seeds", []),
    "Codex": ("Codex app cache", ["Codex"]),
    "Cypress": ("Cypress binaries", []),
    "ms-playwright": ("Playwright browsers", []),
    "JetBrains": ("JetBrains IDE caches", ["idea", "pycharm", "webstorm"]),
    "Steam": ("Steam cache", ["steam_osx", "Steam"]),
    "com.spotify.client": ("Spotify cache", ["Spotify"]),
    "com.tinyspeck.slackmacgap": ("Slack cache", ["Slack"]),
    "us.zoom.xos": ("Zoom cache", ["zoom.us"]),
    "com.hnc.Discord": ("Discord cache", ["Discord"]),
    "notion.id": ("Notion cache", ["Notion"]),
    "com.microsoft.VSCode": ("VS Code cache", ["Code", "Electron"]),
    "com.microsoft.VSCode.ShipIt": ("VS Code update downloads", []),
    "com.todesktop.230313mzl4w4u92.ShipIt": ("Cursor update downloads", []),
    "cursor-compile-cache": ("Cursor compile cache", ["Cursor"]),
    "claude-cli-nodejs": ("Claude Code CLI cache", []),
    "antigravity-updater": ("Antigravity updater downloads", []),
    "SiriTTS": ("Siri voice cache", []),
    "GeoServices": ("Maps tile cache", ["Maps"]),
}

APPLE_SERVICE_CACHES = {
    "CloudKit", "FamilyCircle", "SharedImageCache", "CUAService", "PassKit", "familycircled",
    "Metadata", "Spotlight", "storeassetd", "SiriTTS", "FontRegistry", "GameKit", "Safari",
    "AddressBook", "Maps", "MobileSync", "PhotosLibrary", "icloudmailagent", "Animoji",
}

DOTCACHE_NAMES = {
    "uv": "uv package cache",
    "pip": "pip package cache",
    "pre-commit": "pre-commit hook envs",
    "prisma": "Prisma engines",
    "torch": "PyTorch hub cache",
    "whisper": "Whisper models",
    "lm-studio": "LM Studio cache",
    "puppeteer": "Puppeteer browsers",
    "selenium": "Selenium drivers",
    "gh": "GitHub CLI cache",
    "node": "Node cache",
    "bazel": "Bazel cache",
    "pnpm": "pnpm cache",
    "yarn": "Yarn cache",
    "go-build": "Go build cache",
    "codex-runtimes": "Codex runtimes",
}

JUNK_NAMES = {
    "node_modules", ".next", "__pycache__", ".venv", "venv", ".turbo",
    ".parcel-cache", ".nuxt", ".svelte-kit", ".pytest_cache", ".mypy_cache",
    ".ruff_cache", "target", ".gradle", ".expo", ".angular",
}
JUNK_LABEL = {
    "node_modules": "node_modules",
    ".next": "Next.js build",
    "__pycache__": "Python bytecode",
    ".venv": "Python virtual env",
    "venv": "Python virtual env",
    ".turbo": "Turborepo cache",
    ".parcel-cache": "Parcel cache",
    ".nuxt": "Nuxt build",
    ".svelte-kit": "SvelteKit build",
    ".pytest_cache": "pytest cache",
    ".mypy_cache": "mypy cache",
    ".ruff_cache": "Ruff cache",
    "target": "Rust build output",
    ".gradle": "Gradle cache",
    ".expo": "Expo cache",
    ".angular": "Angular cache",
}
SKIP_TOP = {"Library", "Applications", "Music", "Movies", "Pictures", "Public", ".Trash"}
PROJECT_MARKERS = ("package.json", "pyproject.toml", "requirements.txt", "Cargo.toml",
                   "setup.py", "uv.lock", "Pipfile", "go.mod", ".git")
TEXT_EXT = (".py", ".ipynb", ".yaml", ".yml", ".json", ".toml", ".sh", ".js", ".ts",
            ".tsx", ".cfg", ".ini", ".env", ".txt", ".md")
SPECIAL_TEXT_NAMES = ("Dockerfile", "docker-compose.yml", "compose.yaml", "compose.yml")


REGEN_DIRS = {"dist", "build", "out", "build-cache", "cache", "coverage", "vite", "webpack", "tmp", "temp",
              "logs", "turbo", "output", "vercel", "netlify", "serverless", "storybook-static", "derived",
              "deriveddata", "pytest_cache", "next", "nuxt", "svelte-kit", "parcel-cache", "expo", "eggs",
              "sass-cache", "docusaurus", "angular", "wrangler", "pnpm-store"}
DATA_DIRS = {"models", "data", "datasets", "checkpoints", "outputs", "wandb", "runs", "mlruns", "weights",
             "vault", "vaults", "backups", "evidence", "artifacts", "results", "lightning_logs", "uploads"}
NEVER_GITIGNORED = {".git", ".env", ".claude", ".vscode", ".idea", "secrets", ".ssh"}


def gitignored_dirs(proj):
    """Root-level folders in proj that its .gitignore matches. Returns (path, name, pattern)."""
    try:
        entries = [e for e in os.scandir(proj) if e.is_dir(follow_symlinks=False)
                   and e.name not in JUNK_NAMES | NEVER_GITIGNORED and not e.name.startswith(".env")]
    except OSError:
        return []
    if not entries:
        return []
    r = run(["git", "-C", proj, "check-ignore", "-z", "--stdin"],
            timeout=15, input="\0".join(e.name for e in entries) + "\0")
    if r is None or r.returncode not in (0, 1):
        return []
    ignored = set(r.stdout.split("\0"))
    tracked = run(["git", "-C", proj, "ls-files", "-z", "--"] + [e.name for e in entries], timeout=15)
    if tracked is None or tracked.returncode != 0:
        return []
    tracked_dirs = {p.split("/", 1)[0] for p in tracked.stdout.split("\0")}
    return [(e.path, e.name, "ignored by git") for e in entries
            if e.name in ignored and e.name not in tracked_dirs]


WEIGHT_EXT = (".safetensors", ".gguf", ".pt", ".pth", ".ckpt", ".onnx", ".bin", ".h5", ".keras", ".tflite",
              ".mlmodel", ".mlpackage", ".npz", ".pb", ".ggml", ".mlx", ".nemo", ".engine", ".pkl", ".joblib")
MODEL_DIR_NAMES = {".models", "models", "checkpoints", "checkpoint", "weights", "pretrained", "ckpt", "ckpts",
                   "model_weights", "hf_models", "lora", "adapters", "merged"}
TRAINED_HINTS = ("lora", "grpo", "sft", "dpo", "ppo", "finetune", "fine-tune", "ft-", "-ft", "checkpoint", "ckpt",
                 "merged", "adapter", "epoch", "step-", "step_", "run-", "trained")


def has_weights(path, depth=3):
    """True if a folder holds model weight files (searched a few levels deep)."""
    if os.path.isfile(path):
        return path.lower().endswith(WEIGHT_EXT)
    stack = [(path, 0)]
    seen = 0
    while stack:
        d, lvl = stack.pop()
        try:
            for e in os.scandir(d):
                seen += 1
                if seen > 5000:
                    return False
                if e.is_dir(follow_symlinks=False):
                    if lvl < depth and e.name not in JUNK_NAMES and e.name != ".git":
                        stack.append((e.path, lvl + 1))
                elif e.name.lower().endswith(WEIGHT_EXT):
                    try:
                        if e.stat(follow_symlinks=False).st_size >= 5 * 1024 * 1024:
                            return True
                    except OSError:
                        pass
        except OSError:
            continue
    return False


def model_spec(path, name, proj, pname):
    low = name.lower()
    trained = any(h in low for h in TRAINED_HINTS)
    spec = {"category": "models", "name": name, "subtitle": "Model in %s" % pname, "paths": [path],
            "project": tilde(proj), "minSize": 20 * 1024 * 1024}
    if trained:
        spec.update(risk="risky", reason="Looks like a model you trained or fine-tuned. Unless it's uploaded somewhere, it can't be downloaded again.")
    else:
        spec.update(risk="caution", reason="Model weights used by %s. Delete only if the project downloads it again or you have a copy." % pname)
    return spec


def git_dirty(path):
    r = run(["git", "-C", path, "status", "--porcelain", "--untracked-files=normal"], timeout=15)
    if r is None or r.returncode != 0:
        return None
    return bool(r.stdout.strip())


def git_unpushed(path):
    r = run(["git", "-C", path, "log", "--oneline", "@{u}..HEAD"], timeout=15)
    if r is None or r.returncode != 0:
        return None  # no upstream
    return len([l for l in r.stdout.splitlines() if l.strip()])


def app_last_used_days(app):
    if sys.platform != "darwin":
        return None
    r = run(["mdls", "-name", "kMDItemLastUsedDate", "-raw", app], timeout=5)
    if r is None or r.returncode != 0 or not r.stdout or "null" in r.stdout:
        return None
    try:
        ts = time.mktime(time.strptime(r.stdout.strip()[:19], "%Y-%m-%d %H:%M:%S")) - time.timezone
        return days_ago(ts)
    except ValueError:
        return None


def bundle_id(app):
    try:
        import plistlib
        with open(os.path.join(app, "Contents", "Info.plist"), "rb") as fh:
            return plistlib.load(fh).get("CFBundleIdentifier", "")
    except Exception:
        return ""


class Scan:
    def __init__(self):
        self.lock = threading.Lock()
        self.operation_lock = threading.Lock()
        self.items = {}
        self.status = {"running": False, "phase": "idle", "message": "", "progress": 0.0,
                       "started": 0, "finished": 0}
        self.docker = {"available": False, "running": False, "message": "", "disk": None}
        self.procs = []
        self.projects = []
        self.worktrees = []
        self.home_du = None
        self.counter = 0

    # ---- bookkeeping -----------------------------------------------------
    def new_id(self):
        self.counter += 1
        return "i%d" % self.counter

    def add(self, item):
        if item.get("kind") in ("manual", "snapshots"):
            item["id"] = self.new_id()
            item.setdefault("lastUsedDays", None)
            item.setdefault("usedBy", [])
            with self.lock:
                self.items[item["id"]] = item
            return
        if item.get("kind", "path") == "path":
            paths = [p for p in item["paths"] if is_path_allowed(p)]
            if not paths:
                return
            item["paths"] = paths
            try:
                item["_identities"] = {p: path_identity(p) for p in paths}
            except OSError:
                return  # changed or disappeared while measuring
            item.setdefault("display", tilde(paths[0]))
        if item.get("size", 0) < item.get("minSize", MIN_SIZE) and item.get("kind", "path") == "path":
            return
        item["id"] = self.new_id()
        item.setdefault("lastUsedDays", None)
        item.setdefault("usedBy", [])
        with self.lock:
            self.items[item["id"]] = item

    def set_status(self, phase, message, progress):
        with self.lock:
            self.status.update(phase=phase, message=message, progress=progress)

    def snapshot(self):
        with self.lock:
            return {
                "status": dict(self.status),
                "items": copy.deepcopy([{k: v for k, v in item.items() if not k.startswith("_")}
                                         for item in self.items.values()]),
                "docker": dict(self.docker),
                "disk": disk_info(),
                "home": HOME,
            }

    # ---- main --------------------------------------------------------------
    def start(self):
        if not self.operation_lock.acquire(blocking=False):
            return False
        with self.lock:
            if self.status["running"]:
                self.operation_lock.release()
                return False
            self.items = {}
            self.projects = []
            self.worktrees = []
            self.docker = {"available": False, "running": False, "message": "", "disk": None}
            self.status.update(running=True, phase="start", message="Starting scan",
                               progress=0.0, started=time.time(), finished=0, errors=[])
        threading.Thread(target=self._run, daemon=True).start()
        return True

    def _run(self):
        try:
            self.procs = running_processes()
            self.home_du = None
            threading.Thread(target=self._measure_home, daemon=True).start()
            steps = [
                ("caches", "Looking through app caches", self.scan_caches),
                ("models", "Finding AI models and datasets", self.scan_models),
                ("projects", "Walking your projects for build junk", self.scan_projects),
                ("docker", "Asking Docker what it is storing", self.scan_docker),
                ("logs", "Checking logs and Trash", self.scan_logs_trash),
                ("tools", "Checking toolchains and agent copies", self.scan_tools),
                ("apps", "Measuring apps and app data", self.scan_apps),
                ("system", "Checking Time Machine snapshots and swap", self.scan_system),
                ("downloads", "Looking for big files and folders", self.scan_downloads),
                ("refs", "Checking which projects use your models and images", self.scan_references),
            ]
            for i, (phase, msg, fn) in enumerate(steps):
                self.set_status(phase, msg, i / float(len(steps)))
                try:
                    fn()
                except Exception as exc:  # keep going if one scanner fails
                    sys.stderr.write("scanner %s failed: %r\n" % (phase, exc))
                    with self.lock:
                        self.status["errors"].append(phase)
            self.set_status("done", "Scan complete" if not self.status["errors"] else
                            "Scan finished with unavailable categories: " + ", ".join(self.status["errors"]), 1.0)
        finally:
            with self.lock:
                self.status.update(running=False, finished=time.time())
            self.operation_lock.release()

    def _sized(self, specs):
        """specs: list of dicts with 'paths'. Size them in parallel, then add."""
        def work(spec):
            spec["size"] = sum(disk_size(p) for p in spec["paths"])
            if spec.get("lastUsedDays") is None:
                spec["lastUsedDays"] = days_ago(max(newest_mtime(p, 0) for p in spec["paths"]))
            return spec
        with ThreadPoolExecutor(max_workers=8) as ex:
            for spec in ex.map(work, specs):
                self.add(spec)

    # ---- caches --------------------------------------------------------------
    def scan_caches(self):
        specs = []
        lc = os.path.join(HOME, "Library", "Caches")
        if os.path.isdir(lc):
            for e in sorted(os.scandir(lc), key=lambda e: e.name.lower()):
                name = e.name
                if name.startswith("com.apple.") or name.startswith("com.anthropic.") or name.startswith(".") or name == "DeepFilterNet":
                    continue
                if name in APPLE_SERVICE_CACHES or re.match(r"^[a-z]+d$", name):
                    continue  # macOS background services (e.g. askpermissiond)
                if not e.is_dir(follow_symlinks=False) or not readable(e.path):
                    continue
                label, procs = CACHE_NAMES.get(name, (None, None))
                if not label:
                    short = name.split(".")[-1] if name.count(".") >= 2 else name
                    if short in APPLE_SERVICE_CACHES:
                        continue
                    label = "%s cache" % short
                    procs = [short]
                spec = {"category": "caches", "name": label, "paths": [e.path],
                        "risk": "safe", "reason": "Apps rebuild their cache automatically when needed."}
                if name == "ms-playwright":
                    spec.update(risk="caution", reason="Browsers used by Playwright tests. Reinstall with `npx playwright install`.")
                elif name == "Cypress":
                    spec.update(risk="caution", reason="Cypress test runner binary. Reinstalls on next `npm install`.")
                elif procs and app_running(procs, self.procs):
                    spec.update(risk="caution", running=True,
                                reason="This app is open right now. Quit it first, or it may refill the cache straight away.")
                specs.append(spec)

        dc = os.path.join(HOME, ".cache")
        if os.path.isdir(dc):
            for e in os.scandir(dc):
                if not e.is_dir(follow_symlinks=False) or e.name == "huggingface" or not readable(e.path):
                    continue
                if e.name in ("lm-studio", "whisper", "torch"):
                    continue  # handled by models
                if e.name == "codex-runtimes":
                    for r in os.scandir(e.path):
                        if not r.is_dir(follow_symlinks=False):
                            continue
                        if r.name.startswith("codex-runtime-install-"):
                            specs.append({"category": "caches", "name": "Leftover Codex installer",
                                          "paths": [r.path], "risk": "safe",
                                          "reason": "Temporary folder from a Codex update that was never cleaned up."})
                        else:
                            specs.append({"category": "caches", "name": "Codex runtime", "paths": [r.path],
                                          "risk": "risky",
                                          "reason": "The runtime the Codex app runs on. Deleting it breaks Codex until it re-downloads."})
                    continue
                label = DOTCACHE_NAMES.get(e.name, "%s cache" % e.name)
                specs.append({"category": "caches", "name": label, "paths": [e.path], "risk": "safe",
                              "reason": "Tool cache in ~/.cache. Downloaded again when the tool needs it."})

        extra = [
            (".npm/_cacache", "npm package cache", "safe", "npm downloads packages again when you install."),
            (".npm/_npx", "npx package cache", "safe", "Packages run with npx. Downloaded again on next use."),
            (".pnpm-store", "pnpm store", "caution", "Shared pnpm store. Projects relink from it; run `pnpm install` afterwards."),
            ("Library/pnpm/store", "pnpm store", "caution", "Shared pnpm store. Projects relink from it; run `pnpm install` afterwards."),
            (".yarn/berry/cache", "Yarn cache", "safe", "Yarn downloads packages again when you install."),
            (".bun/install/cache", "Bun package cache", "safe", "Bun downloads packages again when you install."),
            (".gradle/caches", "Gradle caches", "safe", "Gradle downloads dependencies again on next build."),
            (".m2/repository", "Maven repository", "caution", "Maven re-downloads dependencies; first build will be slow."),
            (".cargo/registry", "Cargo registry", "safe", "Rust crates are downloaded again on next build."),
            ("go/pkg/mod", "Go module cache", "caution", "Go modules re-download on next build. Folder is read-only; may need permissions."),
            (".conda/pkgs", "Conda package cache", "safe", "Downloaded conda packages. Your environments keep working."),
            ("miniconda3/pkgs", "Conda package cache", "safe", "Downloaded conda packages. Your environments keep working."),
            ("anaconda3/pkgs", "Conda package cache", "safe", "Downloaded conda packages. Your environments keep working."),
            ("Library/Developer/Xcode/DerivedData", "Xcode DerivedData", "safe", "Xcode build products. Rebuilt on next build."),
            ("Library/Developer/Xcode/iOS DeviceSupport", "iOS device support files", "safe", "Re-created when you connect an iPhone to Xcode."),
            ("Library/Developer/CoreSimulator/Caches", "Simulator caches", "safe", "Rebuilt by the iOS Simulator."),
            ("Library/Developer/Xcode/Archives", "Xcode archives", "risky", "Needed to symbolicate crash reports for apps you shipped."),
            (".nvm/.cache", "nvm download cache", "safe", "Node installers that nvm already unpacked."),
            (".rustup/downloads", "rustup downloads", "safe", "Leftover toolchain downloads."),
        ]
        for rel, label, risk, reason in extra:
            p = os.path.join(HOME, rel)
            if os.path.isdir(p) and readable(p):
                specs.append({"category": "caches", "name": label, "paths": [p], "risk": risk, "reason": reason})
        self._sized(specs)

    # ---- models --------------------------------------------------------------
    def scan_models(self):
        specs = []
        hub = os.path.join(HOME, ".cache", "huggingface", "hub")
        if os.path.isdir(hub):
            for e in os.scandir(hub):
                m = re.match(r"^(models|datasets|spaces)--(.+)$", e.name)
                if not m or not e.is_dir(follow_symlinks=False):
                    continue
                kind, repo = m.group(1), m.group(2).replace("--", "/")
                specs.append({
                    "category": "models",
                    "name": repo,
                    "subtitle": {"models": "Hugging Face model", "datasets": "Hugging Face dataset",
                                 "spaces": "Hugging Face space"}[kind],
                    "paths": [e.path], "risk": "safe", "repo": repo,
                    "reason": "Downloaded again the next time code loads `%s`." % repo,
                })
        hf = os.path.join(HOME, ".cache", "huggingface")
        for sub, label in (("xet", "Hugging Face transfer cache"), ("datasets", "Processed datasets cache")):
            p = os.path.join(hf, sub)
            if os.path.isdir(p):
                specs.append({"category": "models", "name": label, "paths": [p], "risk": "safe",
                              "reason": "Intermediate files. Hugging Face recreates them when needed."})

        ollama = os.path.join(HOME, ".ollama", "models")
        if os.path.isdir(ollama):
            specs.append({"category": "models", "name": "Ollama models", "subtitle": "All local Ollama models",
                          "paths": [ollama], "risk": "caution",
                          "reason": "Every model you pulled with Ollama. Use `ollama rm` to remove one at a time; deleting this removes all of them."})

        for base in (os.path.join(HOME, ".lmstudio", "models"), os.path.join(HOME, ".cache", "lm-studio", "models")):
            if os.path.isdir(base):
                for pub in os.scandir(base):
                    if not pub.is_dir(follow_symlinks=False):
                        continue
                    for mod in os.scandir(pub.path):
                        if mod.is_dir(follow_symlinks=False):
                            specs.append({"category": "models", "name": "%s/%s" % (pub.name, mod.name),
                                          "subtitle": "LM Studio model", "paths": [mod.path], "risk": "safe",
                                          "reason": "Re-download it from LM Studio when you want it back."})

        singles = [
            (".cache/torch", "PyTorch hub cache", "safe", "Pretrained weights fetched by torch.hub. Downloaded again when needed."),
            (".cache/whisper", "Whisper models", "safe", "Downloaded again the next time Whisper runs."),
            (".u2net", "rembg background-removal models", "safe", "Downloaded again the next time rembg runs."),
            (".keras", "Keras datasets and models", "caution", "May also hold your keras.json config."),
            (".unsloth", "Unsloth files", "caution", "Unsloth compiled kernels and downloads. Rebuilt on next run, which is slower the first time."),
            (".cache/lm-studio", "LM Studio cache", "caution", "Includes LM Studio downloads."),
            ("Library/Caches/DeepFilterNet", "DeepFilterNet models", "safe", "Downloaded again on next use."),
        ]
        for rel, label, risk, reason in singles:
            p = os.path.join(HOME, rel)
            if os.path.isdir(p) and readable(p):
                if rel == ".cache/lm-studio" and os.path.isdir(os.path.join(p, "models")):
                    continue
                specs.append({"category": "models", "name": label, "paths": [p], "risk": risk, "reason": reason})
        self._sized(specs)

    # ---- projects --------------------------------------------------------------
    def scan_projects(self):
        found = []  # (junk_path, project_dir, name)
        model_dirs, model_files = [], []
        projects = set()
        roots = []
        try:
            for e in os.scandir(HOME):
                if e.name in SKIP_TOP or e.name.startswith(".") or not e.is_dir(follow_symlinks=False):
                    continue
                roots.append(e.path)
        except OSError:
            pass

        def walk(d, depth):
            if depth > 7:
                return
            try:
                entries = list(os.scandir(d))
            except OSError:
                return
            names = set(e.name for e in entries)
            if any(m in names for m in PROJECT_MARKERS):
                projects.add(d)
            for e in entries:
                if not e.is_dir(follow_symlinks=False):
                    if e.name.lower().endswith(WEIGHT_EXT):
                        try:
                            if e.stat(follow_symlinks=False).st_size >= 100 * 1024 * 1024:
                                model_files.append((e.path, d))
                        except OSError:
                            pass
                    continue
                n = e.name
                if n.lower() in MODEL_DIR_NAMES:
                    model_dirs.append((e.path, d))
                    continue
                if n in JUNK_NAMES:
                    if n == "target" and "Cargo.toml" not in names:
                        continue
                    if n in ("venv", ".venv") and not os.path.exists(os.path.join(e.path, "pyvenv.cfg")):
                        continue
                    if n == ".gradle" and d == HOME:
                        continue
                    found.append((e.path, d, n))
                    continue
                if n == ".git" or n.endswith((".app", ".photoslibrary", ".bundle", ".framework", ".xcassets")):
                    continue
                if n.startswith(".") and n not in (".claude", "worktrees"):
                    continue
                walk(e.path, depth + 1)

        for i, r in enumerate(roots):
            self.set_status("projects", "Walking %s" % tilde(r), (2 + i / float(max(1, len(roots)))) / 11.0)
            walk(r, 1)
        self.projects = sorted(projects)
        self.worktrees = sorted(set(
            os.path.join(p.split("/.claude/worktrees/")[0], ".claude/worktrees", p.split("/.claude/worktrees/")[1].split("/")[0])
            for p in projects if "/.claude/worktrees/" in p))

        # group __pycache__ and tool caches per project so the list stays readable
        grouped = {}
        singles = []
        for path, proj, n in found:
            if n in ("__pycache__", ".pytest_cache", ".mypy_cache", ".ruff_cache"):
                root = self._project_root(proj, projects)
                grouped.setdefault((root, "pycache"), []).append(path)
            else:
                singles.append((path, proj, n))

        specs = []
        now = time.time()
        for path, proj, n in singles:
            pname = os.path.basename(proj)
            agent_copy = "/.claude/worktrees/" in path or "/Documents/Codex/" in path or "/.codex/" in path
            touched = days_ago(newest_mtime(proj, 1))
            spec = {"category": "projects", "name": "%s" % pname, "subtitle": JUNK_LABEL.get(n, n),
                    "paths": [path], "project": tilde(proj), "lastUsedDays": touched}
            has_lock = any(os.path.exists(os.path.join(proj, f)) for f in
                           ("requirements.txt", "pyproject.toml", "uv.lock", "Pipfile", "poetry.lock", "environment.yml", "setup.py"))
            if n in ("node_modules",):
                if agent_copy:
                    spec.update(risk="safe", reason="Inside an AI agent's worktree or task copy, not your main project.")
                elif touched is not None and touched < 7:
                    spec.update(risk="caution", reason="You worked on this project %s. You'll need to run `npm install` before it runs again." % ago_text(touched))
                else:
                    spec.update(risk="safe", reason="Run `npm install` to bring it back when you return to this project.")
            elif n in (".venv", "venv"):
                if not has_lock:
                    spec.update(risk="risky", reason="No requirements.txt, pyproject.toml or lock file found. You may not be able to rebuild this environment exactly.")
                elif agent_copy:
                    spec.update(risk="safe", reason="Inside an AI agent's task copy, and the project has a requirements file to rebuild from.")
                elif touched is not None and touched < 7:
                    spec.update(risk="caution", reason="Active project (%s). Rebuild with `uv sync` or `pip install -r requirements.txt`." % ago_text(touched))
                else:
                    spec.update(risk="caution", reason="Python environment. Rebuild from the project's requirements file when needed.")
            elif n == "target":
                spec.update(risk="safe", reason="Rust build output. `cargo build` recreates it (slow first build).")
            else:
                spec.update(risk="safe", reason="Build cache. Recreated automatically on the next dev or build run.")
            specs.append(spec)

        for (root, _), paths in grouped.items():
            specs.append({"category": "projects", "name": os.path.basename(root), "subtitle": "Python caches (%d folders)" % len(paths),
                          "paths": paths, "project": tilde(root), "display": tilde(root),
                          "risk": "safe", "reason": "Compiled .pyc files and test-tool caches. Python recreates them on the next run.",
                          "lastUsedDays": days_ago(newest_mtime(root, 1))})

        # Model weights stored inside projects (e.g. .models/, checkpoints/)
        model_specs = []
        claimed = set()
        for mdir, proj in model_dirs:
            if not has_weights(mdir):
                continue  # e.g. a Django "models" package, not weights
            claimed.add(mdir)
            proj = self._project_root(proj, projects)
            pname = os.path.basename(proj)
            try:
                kids = list(os.scandir(mdir))
            except OSError:
                continue
            for k in kids:
                if k.name.startswith(".") and k.name != ".locks":
                    continue
                if k.is_dir(follow_symlinks=False) and not has_weights(k.path):
                    continue
                if not k.is_dir(follow_symlinks=False) and not k.name.lower().endswith(WEIGHT_EXT):
                    continue
                model_specs.append(model_spec(k.path, k.name, proj, pname))
        for fpath, proj in model_files:
            if any(fpath.startswith(c + os.sep) for c in claimed) or "/.claude/worktrees/" in fpath:
                continue
            root = self._project_root(proj, projects)
            model_specs.append(model_spec(fpath, os.path.basename(fpath), root, os.path.basename(root)))
        self._sized(model_specs)

        # Folders a project's .gitignore says are generated or local-only
        # (dist, build caches, downloaded models...). Root level of each project.
        already = set(p for p, _, _ in found) | claimed
        for proj in self.projects:
            if "/.claude/worktrees/" in proj:
                continue
            for path, name, why in gitignored_dirs(proj):
                if path in already:
                    continue
                already.add(path)
                low = name.lower().lstrip(".")
                spec = {"category": "projects", "name": os.path.basename(proj), "subtitle": "%s (ignored by git)" % name,
                        "paths": [path], "project": tilde(proj), "lastUsedDays": days_ago(newest_mtime(proj, 1)),
                        "minSize": 20 * 1024 * 1024}
                if low in REGEN_DIRS:
                    spec.update(risk="safe", reason="Generated output your .gitignore excludes. Rebuilt on the next build or run.")
                elif low in DATA_DIRS:
                    spec.update(risk="caution", reason="Ignored by git, so it isn't saved in your repo. Only delete it if you can download or recreate it.")
                else:
                    spec.update(risk="caution", reason="Ignored by git (%s). Usually generated or local-only files; check before deleting." % why)
                specs.append(spec)
        self._sized(specs)

    @staticmethod
    def _project_root(d, projects):
        best = d
        cur = d
        while cur.startswith(HOME + os.sep):
            if cur in projects:
                best = cur
            if os.path.exists(os.path.join(cur, ".git")):
                return cur
            cur = os.path.dirname(cur)
        return best

    # ---- docker ----------------------------------------------------------------
    def scan_docker(self):
        dk = docker_bin()
        raw = os.path.join(HOME, "Library/Containers/com.docker.docker/Data/vms/0/data/Docker.raw")
        disk = disk_size(raw) if os.path.exists(raw) else None
        info = {"available": bool(dk), "running": False, "message": "", "disk": disk}
        if not dk:
            info["message"] = "Docker isn't installed, or the docker command couldn't be found."
            with self.lock:
                self.docker = info
            return
        r = run([dk, "system", "df", "-v", "--format", "{{json .}}"], timeout=60)
        if r is None or r.returncode != 0:
            info["message"] = "Docker Desktop isn't running. Start it to see containers, images and volumes."
            with self.lock:
                self.docker = info
            return
        info["running"] = True
        with self.lock:
            self.docker = info
        try:
            data = json.loads(r.stdout.strip().splitlines()[0])
        except Exception:
            return

        for c in data.get("Containers") or []:
            running = (c.get("State") or "").lower() == "running"
            names = c.get("Names") or c.get("ID")
            self.add({"category": "docker", "kind": "docker", "dtype": "container", "ref": c.get("ID"),
                      "name": names, "subtitle": "Container from %s" % c.get("Image", "?"),
                      "display": c.get("Status", ""), "size": parse_size(c.get("Size", "0")),
                      "risk": "risky" if running else "caution",
                      "reason": "Running right now. It will be stopped and removed." if running else
                      "Stopped container. Anything written inside it (not in a volume) is lost.",
                      "running": running})

        for im in data.get("Images") or []:
            repo, tag = im.get("Repository", "<none>"), im.get("Tag", "<none>")
            ncont = int(str(im.get("Containers", "0")).strip() or 0) if str(im.get("Containers", "0")).strip().isdigit() else 0
            dangling = repo == "<none>"
            name = "Untagged image" if dangling else "%s:%s" % (repo, tag)
            if ncont > 0:
                risk, reason = "risky", "Used by %d container%s. Remove those first, or Docker will refuse." % (ncont, "" if ncont == 1 else "s")
            elif dangling:
                risk, reason = "safe", "Old image layer left behind by a rebuild. Nothing uses it."
            else:
                risk, reason = "caution", "No container currently uses this image. Keep it unless you can rebuild it or pull a saved copy."
            self.add({"category": "docker", "kind": "docker", "dtype": "image", "ref": im.get("ID"),
                      "name": name, "subtitle": "Image created %s" % im.get("CreatedSince", ""),
                      "display": (im.get("ID") or "")[:19], "size": parse_size(im.get("UniqueSize") or im.get("Size", "0")),
                      "risk": risk, "reason": reason, "repo": None if dangling else repo})

        for v in data.get("Volumes") or []:
            links = int(v.get("Links", 0) or 0) if str(v.get("Links", "0")).isdigit() else 0
            self.add({"category": "docker", "kind": "docker", "dtype": "volume", "ref": v.get("Name"),
                      "name": v.get("Name", "")[:40], "subtitle": "Volume", "display": v.get("Driver", "local"),
                      "size": parse_size(v.get("Size", "0")),
                      "risk": "risky" if links else "caution",
                      "reason": "Attached to a container. Volumes usually hold databases and uploads." if links else
                      "Not attached to any container, but volumes often hold database data. Check before removing."})

        bc = data.get("BuildCache") or []
        total = sum(parse_size(b.get("Size", "0")) for b in bc)
        if total:
            self.add({"category": "docker", "kind": "docker", "dtype": "buildcache", "ref": "all",
                      "name": "Build cache", "subtitle": "%d cached build steps" % len(bc), "display": "docker builder prune",
                      "size": total, "risk": "safe", "reason": "Speeds up rebuilds. Your next `docker build` will be slower."})

    # ---- logs & trash -----------------------------------------------------------
    def scan_logs_trash(self):
        specs = []
        logs = os.path.join(HOME, "Library", "Logs")
        if os.path.isdir(logs):
            for e in os.scandir(logs):
                if e.name.startswith("com.apple.") or not readable(e.path) or e.name in ("Claude", "MacSweep.log"):
                    continue
                specs.append({"category": "logs", "name": e.name, "subtitle": "App logs", "paths": [e.path],
                              "risk": "safe", "reason": "Old log files. Only useful when debugging that app."})
        trash = os.path.join(HOME, ".Trash")
        try:
            kids = [os.path.join(trash, n) for n in os.listdir(trash) if n != ".DS_Store"]
            if kids:
                specs.append({"category": "logs", "kind": "manual", "name": "Trash", "subtitle": "%d items" % len(kids),
                              "paths": kids, "size": sum(disk_size(p) for p in kids),
                              "display": "~/.Trash", "risk": "manual",
                              "action": {"type": "app", "target": "Finder", "label": "Open Finder"},
                              "reason": "Review your Trash in Finder, then choose Finder > Empty Trash. This permanently removes its contents."})
        except OSError:
            pass
        self._sized(specs)

    def _measure_home(self):
        r = run(["du", "-skx", HOME], timeout=600)
        if r is not None and r.stdout.strip():
            try:
                self.home_du = int(r.stdout.strip().splitlines()[-1].split()[0]) * 1024
            except ValueError:
                pass

    # ---- dev tools, toolchains, agent copies ---------------------------------------
    def scan_tools(self):
        specs = []
        wts = list(self.worktrees)
        cw = os.path.join(HOME, ".codex", "worktrees")
        if os.path.isdir(cw):
            for e in os.scandir(cw):
                if e.is_dir(follow_symlinks=False):
                    inner = [x.path for x in os.scandir(e.path) if x.is_dir(follow_symlinks=False)] if not os.path.exists(os.path.join(e.path, ".git")) else []
                    wts.extend(inner if len(inner) == 1 else [e.path])
        for path in wts:
            claude = "/.claude/worktrees/" in path
            spec = {"category": "tools", "name": os.path.basename(path), "paths": [path],
                    "subtitle": "Claude Code worktree" if claude else "Codex worktree",
                    "lastUsedDays": days_ago(newest_mtime(path, 1))}
            if claude:
                main = path.split("/.claude/worktrees/")[0]
                spec.update(pruneRepo=main, project=tilde(main))
            dirty, unpushed = git_dirty(path), git_unpushed(path)
            spec["trashOnly"] = True
            if dirty is None or unpushed is None:
                spec.update(risk="risky", reason="Couldn't verify this worktree's changes or upstream. Keep it unless you have saved all work elsewhere.")
            elif dirty:
                spec.update(risk="risky", reason="Has uncommitted changes. Commit and push them first, or they're lost.")
            elif unpushed:
                spec.update(risk="risky", reason="Has %d commit%s that aren't pushed anywhere." % (unpushed, "" if unpushed == 1 else "s"))
            else:
                spec.update(risk="caution", reason="Copy of your repo an AI agent used for a task. No uncommitted work. Safe once its branch is merged or pushed.")
            specs.append(spec)

        cdoc = os.path.join(HOME, "Documents", "Codex")
        if os.path.isdir(cdoc):
            for day in os.scandir(cdoc):
                if not day.is_dir(follow_symlinks=False) or not re.match(r"^\d{4}-\d{2}-\d{2}$", day.name):
                    continue
                for task in os.scandir(day.path):
                    if task.is_dir(follow_symlinks=False):
                        specs.append({"category": "tools", "name": "%s/%s" % (day.name, task.name), "subtitle": "Codex task folder",
                                      "paths": [task.path], "risk": "caution",
                                      "reason": "Folder Codex created for a task on %s. Keep it if the results aren't saved elsewhere." % day.name})

        singles = [
            (".codex/sessions", "Codex session history", "caution", "Your past Codex conversations. You won't be able to resume them afterwards."),
            (".codex/log", "Codex logs", "safe", "Debug logs."),
            (".gemini/antigravity-backup", "Antigravity backup", "caution", "A backup Antigravity made of its own data. Your current setup is untouched."),
            (".gemini/antigravity-browser-profile", "Antigravity browser profile", "caution", "Browser profile the Antigravity agent uses. You'll have to sign in to sites again."),
            ("Library/Android/sdk/system-images", "Android emulator images", "caution", "Reinstall from Android Studio's SDK Manager when needed."),
            (".android/avd", "Android virtual devices", "caution", "Your emulators and their data."),
        ]
        for rel, label, risk, reason in singles:
            p = os.path.join(HOME, rel)
            if os.path.isdir(p) and readable(p):
                specs.append({"category": "tools", "name": label, "paths": [p], "risk": risk, "reason": reason})

        # Rust toolchains
        tc = os.path.join(HOME, ".rustup", "toolchains")
        default = ""
        try:
            with open(os.path.join(HOME, ".rustup", "settings.toml")) as fh:
                m = re.search(r'default_toolchain\s*=\s*"([^"]+)"', fh.read())
                default = m.group(1) if m else ""
        except OSError:
            pass
        if os.path.isdir(tc):
            for e in os.scandir(tc):
                if not e.is_dir(follow_symlinks=False):
                    continue
                is_def = default and e.name.startswith(default)
                specs.append({"category": "tools", "name": e.name, "subtitle": "Rust toolchain", "paths": [e.path],
                              "risk": "risky" if is_def else "safe",
                              "reason": "Your default Rust toolchain. Cargo stops working until you reinstall it." if is_def else
                              "Extra Rust toolchain. Reinstall with `rustup toolchain install %s` if needed." % e.name.split("-")[0]})

        # Node versions (nvm)
        nv = os.path.join(HOME, ".nvm", "versions", "node")
        alias = ""
        try:
            with open(os.path.join(HOME, ".nvm", "alias", "default")) as fh:
                alias = fh.read().strip().lstrip("v")
        except OSError:
            pass
        if os.path.isdir(nv):
            vers = [e for e in os.scandir(nv) if e.is_dir(follow_symlinks=False)]
            newest = sorted(vers, key=lambda e: [int(x) if x.isdigit() else 0 for x in e.name.lstrip("v").split(".")])[-1].name if vers else ""
            for e in vers:
                v = e.name.lstrip("v")
                is_def = (alias and (v == alias or v.startswith(alias + "."))) or (not alias and e.name == newest)
                specs.append({"category": "tools", "name": "Node %s" % e.name, "subtitle": "nvm version", "paths": [e.path],
                              "risk": "risky" if is_def else "caution",
                              "reason": "Your default Node version." if is_def else
                              "Older Node version. Reinstall with `nvm install %s` if a project needs it. Its global npm packages go too." % v})

        # Python versions (pyenv) and conda envs
        pv = os.path.join(HOME, ".pyenv", "versions")
        gver = ""
        try:
            with open(os.path.join(HOME, ".pyenv", "version")) as fh:
                gver = fh.read().split()[0]
        except (OSError, IndexError):
            pass
        if os.path.isdir(pv):
            for e in os.scandir(pv):
                if e.is_dir(follow_symlinks=False):
                    is_def = e.name == gver
                    specs.append({"category": "tools", "name": "Python %s" % e.name, "subtitle": "pyenv version", "paths": [e.path],
                                  "risk": "risky" if is_def else "caution",
                                  "reason": "Your global pyenv Python." if is_def else "Reinstall with `pyenv install %s`. Virtualenvs built on it stop working." % e.name})
        for base in ("miniconda3/envs", "anaconda3/envs", "miniforge3/envs", ".conda/envs"):
            p = os.path.join(HOME, base)
            if os.path.isdir(p):
                for e in os.scandir(p):
                    if e.is_dir(follow_symlinks=False):
                        specs.append({"category": "tools", "name": e.name, "subtitle": "Conda environment", "paths": [e.path], "risk": "caution",
                                      "reason": "Projects using this environment stop working until you recreate it."})
        self._sized(specs)

    # ---- apps and app data ----------------------------------------------------------
    def scan_apps(self):
        specs = []
        procs = self.procs
        for base in ("/Applications", os.path.join(HOME, "Applications")):
            try:
                entries = [e for e in os.scandir(base) if e.name.endswith(".app") and e.name not in NEVER_APPS]
            except OSError:
                continue
            for e in entries:
                if e.is_symlink():
                    continue
                bid = bundle_id(e.path)
                last = app_last_used_days(e.path)
                running = any(("/" + e.name + "/") in p for p in procs)
                spec = {"category": "apps", "name": e.name[:-4], "subtitle": "App", "paths": [e.path], "trashOnly": True,
                        "lastUsedDays": last, "usedLabel": "last opened", "minSize": 20 * 1024 * 1024}
                tail = " It moves to the Trash; its settings in Library stay."
                if running:
                    spec.update(risk="risky", reason="Open right now. Quit it before removing it.")
                elif bid.startswith("com.apple."):
                    spec.update(risk="caution", reason="Apple app. You can reinstall it free from the App Store." + tail)
                elif last is None:
                    spec.update(risk="caution", reason="macOS has no record of when you last opened it." + tail)
                elif last > 90:
                    spec.update(risk="safe", reason="Not opened in %d days." % last + tail)
                else:
                    spec.update(risk="caution", reason="You opened it %s." % ago_text(last) + tail)
                specs.append(spec)
        self._sized(specs)

        # caches inside Application Support (Chrome, VS Code, Cursor, Slack, Discord...)
        cache_specs = []
        asup = os.path.join(HOME, "Library", "Application Support")
        if readable(asup):
            for app in os.scandir(asup):
                n = app.name
                if not app.is_dir(follow_symlinks=False) or n.startswith(("com.apple.", "com.anthropic")) or n in ("MobileSync", "Claude", "AddressBook", "CallHistoryDB", "Knowledge"):
                    continue
                if not readable(app.path):
                    continue
                hits = []
                stack = [(app.path, 1)]
                while stack:
                    d, depth = stack.pop()
                    try:
                        kids = [k for k in os.scandir(d) if k.is_dir(follow_symlinks=False)]
                    except OSError:
                        continue
                    for k in kids:
                        if k.name in CACHE_DIR_NAMES:
                            hits.append(k.path)
                        elif k.name == "Service Worker" and os.path.isdir(os.path.join(k.path, "CacheStorage")):
                            hits.append(os.path.join(k.path, "CacheStorage"))
                        elif k.name == "Crashpad" and os.path.isdir(os.path.join(k.path, "completed")):
                            hits.append(os.path.join(k.path, "completed"))
                        elif depth < 3 and k.name not in ("IndexedDB", "Local Storage", "node_modules", "extensions", "User", "Extensions", "databases", "Session Storage"):
                            stack.append((k.path, depth + 1))
                if hits:
                    label = {"Google": "Google Chrome", "BraveSoftware": "Brave", "Code": "VS Code"}.get(n, n)
                    is_running = app_running([label, n], procs)
                    cache_specs.append({"category": "caches", "name": "%s web cache" % label,
                                        "subtitle": "Application Support", "paths": hits, "display": tilde(app.path),
                                        "risk": "caution" if is_running else "safe",
                                        "reason": ("%s is open. Quit it first so it doesn't rebuild the cache straight away." % label) if is_running else
                                        "Web and GPU caches the app rebuilds. Your logins, settings and data are not touched."})

        # caches inside sandboxed app containers
        for base, sub in ((os.path.join(HOME, "Library", "Containers"), ("Data", "Library", "Caches")),
                          (os.path.join(HOME, "Library", "Group Containers"), ("Library", "Caches"))):
            try:
                conts = list(os.scandir(base))
            except OSError:
                continue
            for c in conts:
                if c.name.startswith(("com.apple.", "group.com.apple.")) or ".com.apple." in c.name:
                    continue
                cdir = os.path.join(c.path, *sub)
                if not os.path.isdir(cdir) or not readable(cdir):
                    continue
                try:
                    kids = [k.path for k in os.scandir(cdir)]
                except OSError:
                    continue
                if not kids:
                    continue
                short = c.name.split(".")[-1]
                label = {"slackmacgap": "Slack", "WhatsApp": "WhatsApp", "docker": "Docker"}.get(short, short)
                is_running = app_running([label], procs)
                cache_specs.append({"category": "caches", "name": "%s cache" % label, "subtitle": "App container", "paths": kids,
                                    "display": tilde(cdir), "risk": "caution" if is_running else "safe",
                                    "reason": ("%s is open. Quit it first." % label) if is_running else "Cache inside the app's sandbox. Rebuilt automatically."})
        self._sized(cache_specs)

        # Big app data you clean from inside the app
        guides = [
            ("Library/Group Containers/group.net.whatsapp.WhatsApp.shared/Message", "WhatsApp chat media", "WhatsApp",
             "Photos, videos and voice notes from your chats. Delete them inside WhatsApp (Settings, Storage and data, Manage storage) so your chats don't break."),
            ("Library/Group Containers/6N38VWS5BX.ru.keepcoder.Telegram", "Telegram media", "Telegram",
             "Clear it inside Telegram: Settings, Data and Storage, Storage Usage, Clear cache."),
            ("Library/Messages/Attachments", "Messages attachments", "Messages",
             "Photos and files from iMessage. In Messages, Settings, General, set Keep messages to 1 year, or delete big conversations."),
            ("Library/Application Support/MobileSync/Backup", "iPhone and iPad backups", "Finder",
             "Old device backups. Remove them in Finder: select your iPhone, then Manage Backups."),
        ]
        for rel, label, app, reason in guides:
            p = os.path.join(HOME, rel)
            if not os.path.isdir(p) or not readable(p):
                continue
            sz = disk_size(p)
            if sz < 300 * 1024 * 1024:
                continue
            self.add({"category": "apps", "kind": "manual", "name": label, "subtitle": "Clean inside %s" % app,
                      "display": tilde(p), "size": sz, "risk": "manual", "reason": reason,
                      "action": {"type": "app", "target": app, "label": "Open %s" % app}})
        pics = os.path.join(HOME, "Pictures")
        try:
            for e in os.scandir(pics):
                if e.name.endswith(".photoslibrary") and readable(e.path):
                    sz = disk_size(e.path)
                    if sz > 1024 ** 3:
                        self.add({"category": "apps", "kind": "manual", "name": "Photos library", "subtitle": "Clean inside Photos",
                                  "display": tilde(e.path), "size": sz, "risk": "manual",
                                  "reason": "Turn on Optimize Mac Storage in Photos, Settings, iCloud, or delete videos you don't need.",
                                  "action": {"type": "app", "target": "Photos", "label": "Open Photos"}})
        except OSError:
            pass

    # ---- system ------------------------------------------------------------------------
    def scan_system(self):
        if sys.platform == "darwin":
            r = run(["tmutil", "listlocalsnapshots", "/"], timeout=30)
            snaps = [l.strip() for l in (r.stdout if r else "").splitlines() if "com.apple.TimeMachine" in l]
            if snaps:
                self.add({"category": "system", "kind": "manual", "name": "Time Machine local snapshots",
                          "subtitle": "%d snapshot%s" % (len(snaps), "" if len(snaps) == 1 else "s"), "display": "tmutil deletelocalsnapshots /",
                          "size": 0, "sizeUnknown": True, "risk": "manual",
                          "action": {"type": "url", "target": "x-apple.systempreferences:com.apple.preference.timemachine", "label": "Open Time Machine"},
                          "reason": "macOS manages these recovery copies automatically and removes them when space is needed. Review your backup settings in Time Machine."})
            r = run(["sysctl", "-n", "vm.swapusage"], timeout=5)
            m = re.search(r"used = ([\d.]+)M", r.stdout if r else "")
            if m and float(m.group(1)) > 500:
                self.add({"category": "system", "kind": "manual", "name": "Swap memory", "subtitle": "Freed by restarting",
                          "display": "/private/var/vm", "size": int(float(m.group(1)) * 1024 * 1024), "risk": "manual",
                          "reason": "Memory macOS moved to disk because RAM was full. Restarting your Mac clears it."})
        # Everything outside the home folder: macOS, apps, system data
        for _ in range(180):
            if self.home_du is not None:
                break
            self.set_status("system", "Measuring your home folder", 9.5 / 11.0)
            time.sleep(0.5)
        d = disk_info()
        outside = max(0, d["used"] - self.home_du) if self.home_du else 0
        self.add({"category": "system", "kind": "manual", "name": "macOS, apps and system data",
                  "subtitle": "Outside your home folder", "display": "/", "size": outside, "sizeUnknown": not outside, "risk": "manual",
                  "reason": "macOS itself, installed apps, swap, Time Machine snapshots and system caches. The apps and snapshots are listed here; System Settings shows the rest.",
                  "action": {"type": "url", "target": "x-apple.systempreferences:com.apple.settings.Storage", "label": "Open Storage settings"}})

    # ---- downloads ---------------------------------------------------------------
    def scan_downloads(self):
        specs = []
        # big top-level folders in your home folder and Documents
        skip = SKIP_TOP | {"Downloads", "Documents", "Desktop"}
        cands = []
        for base in (HOME, os.path.join(HOME, "Documents"), os.path.join(HOME, "Desktop")):
            try:
                for e in os.scandir(base):
                    if e.is_dir(follow_symlinks=False) and not e.name.startswith(".") and (base != HOME or e.name not in skip):
                        if base == os.path.join(HOME, "Documents") and e.name == "Codex":
                            continue
                        cands.append(e.path)
            except OSError:
                pass
        def size_it(p):
            return p, disk_size(p)
        with ThreadPoolExecutor(max_workers=6) as ex:
            for p, sz in ex.map(size_it, cands):
                if sz < 1024 ** 3:
                    continue
                isgit = os.path.isdir(os.path.join(p, ".git"))
                reason = "Your own folder. It moves to the Trash so you can restore it."
                if isgit:
                    dirty, unpushed = git_dirty(p), git_unpushed(p)
                    if dirty or unpushed:
                        reason = "Git repo with uncommitted or unpushed work. Push it before removing. It moves to the Trash."
                    elif dirty is None or unpushed is None:
                        reason = "Couldn't verify this repo's changes or upstream. Keep it unless its work is saved elsewhere. It moves to the Trash."
                    else:
                        reason = "No uncommitted changes or unpushed commits found. Its build junk is listed under Project junk; remove those first. It moves to the Trash."
                self.add({"category": "downloads", "name": os.path.basename(p), "subtitle": "Git project" if isgit else "Folder",
                          "paths": [p], "size": sz, "lastUsedDays": days_ago(newest_mtime(p, 1)), "trashOnly": True,
                          "risk": "risky" if isgit and ("uncommitted" in reason) else "caution", "reason": reason, "overlaps": True})
        dl = os.path.join(HOME, "Downloads")
        if not os.path.isdir(dl):
            return
        try:
            entries = list(os.scandir(dl))
        except OSError:
            return
        for e in entries:
            if e.name.startswith("."):
                continue
            low = e.name.lower()
            installer = low.endswith((".dmg", ".pkg", ".iso", ".xip"))
            try:
                size = disk_size(e.path)
                mt = e.stat(follow_symlinks=False).st_mtime
            except OSError:
                continue
            if size < (50 if installer else 200) * 1024 * 1024:
                continue
            spec = {"category": "downloads", "name": e.name, "paths": [e.path], "size": size,
                    "lastUsedDays": days_ago(mt), "trashOnly": True,
                    "subtitle": "Installer" if installer else ("Folder" if e.is_dir() else "File")}
            if installer:
                spec.update(risk="safe", reason="Installer you probably already used. Moves to the Trash, so you can still restore it.")
            else:
                spec.update(risk="caution", reason="Your own file. Make sure you don't need it. It moves to the Trash, not deleted.")
            self.add(spec)

    # ---- references --------------------------------------------------------------
    def scan_references(self):
        with self.lock:
            targets = [(i["id"], i["repo"]) for i in self.items.values() if i.get("repo")]
        if not targets or not self.projects:
            return
        needles = {}
        for iid, repo in targets:
            needles.setdefault(repo, []).append(iid)
        deadline = time.time() + 25
        files_seen = 0
        hits = {}  # repo -> set(project)
        tops = [p for p in self.projects if not any(p != q and p.startswith(q + os.sep) for q in self.projects)]
        skip = JUNK_NAMES | {".git", "dist", "build", "out", "data", "checkpoints", "wandb", "outputs"}
        for proj in tops:
            if time.time() > deadline:
                break
            for root, dirs, files in os.walk(proj):
                dirs[:] = [d for d in dirs if d not in skip and not d.startswith(".")]
                for f in files:
                    if not (f.endswith(TEXT_EXT) or f in SPECIAL_TEXT_NAMES):
                        continue
                    fp = os.path.join(root, f)
                    try:
                        if os.path.getsize(fp) > 1500000:
                            continue
                        with open(fp, "r", errors="ignore") as fh:
                            text = fh.read()
                    except OSError:
                        continue
                    files_seen += 1
                    for repo in needles:
                        if repo in text:
                            hits.setdefault(repo, set()).add(tilde(proj))
                if time.time() > deadline or files_seen > 60000:
                    break
        with self.lock:
            for repo, projs in hits.items():
                for iid in needles[repo]:
                    it = self.items.get(iid)
                    if not it:
                        continue
                    it["usedBy"] = sorted(projs)
                    if it["risk"] == "safe":
                        it["risk"] = "caution"
                    names = ", ".join(os.path.basename(p) for p in sorted(projs)[:3])
                    extra = " and %d more" % (len(projs) - 3) if len(projs) > 3 else ""
                    if it["category"] == "docker":
                        it["reason"] = "Referenced in %s%s. Rebuild or pull it before running that project again." % (names, extra)
                    else:
                        it["reason"] = "Used in code in %s%s. It downloads again (%s) the next time that code runs." % (names, extra, human(it.get("size", 0)))


def ago_text(d):
    if d is None:
        return "a while ago"
    if d == 0:
        return "today"
    if d == 1:
        return "yesterday"
    return "%d days ago" % d


# --------------------------------------------------------------------------
# Docker helpers
# --------------------------------------------------------------------------

def docker_bin():
    for p in (shutil.which("docker"), "/usr/local/bin/docker", "/opt/homebrew/bin/docker",
              "/Applications/Docker.app/Contents/Resources/bin/docker",
              os.path.join(HOME, ".docker/bin/docker"), os.path.join(HOME, ".orbstack/bin/docker")):
        if p and os.path.exists(p):
            return p
    return None


def run(cmd, timeout=120, input=None):
    try:
        env = dict(os.environ)
        env["PATH"] = env.get("PATH", "") + ":/usr/local/bin:/opt/homebrew/bin:/Applications/Docker.app/Contents/Resources/bin"
        if cmd[0] == "git" and sys.platform == "darwin" and shutil.which("git", path=env["PATH"]) == "/usr/bin/git":
            if subprocess.run(["xcode-select", "-p"], capture_output=True, timeout=5).returncode:
                return None  # avoid triggering Apple's developer-tools installer
        return subprocess.run(cmd, capture_output=True, text=True, timeout=timeout, env=env, input=input)
    except Exception:
        return None


def parse_size(s):
    s = str(s or "0").strip().split(" ")[0]
    m = re.match(r"^([\d.]+)\s*([kKMGT]?i?B?)", s)
    if not m:
        return 0
    n = float(m.group(1))
    u = m.group(2).upper().replace("I", "")
    mult = {"": 1, "B": 1, "KB": 1e3, "K": 1e3, "MB": 1e6, "M": 1e6, "GB": 1e9, "G": 1e9, "TB": 1e12, "T": 1e12}.get(u, 1)
    return int(n * mult)


# --------------------------------------------------------------------------
# Deleting
# --------------------------------------------------------------------------

def remove_path(p, expected, to_trash=False):
    """Pin the scanned parent directory so a replaced symlink cannot redirect cleanup."""
    with_parent = os.open(expected[0], os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
    try:
        ps = os.fstat(with_parent)
        name = os.path.basename(p)
        s = os.stat(name, dir_fd=with_parent, follow_symlinks=False)
        identity = (expected[0], ps.st_dev, ps.st_ino, s.st_dev, s.st_ino, s.st_mode, s.st_mtime_ns)
        if identity != expected or path_identity(p) != expected or not is_path_allowed(p):
            raise OSError("This item changed since scanning. Rescan before cleaning it.")
        if to_trash:
            trash = os.path.join(HOME, ".Trash")
            if os.path.realpath(trash) != trash:
                raise OSError("The Trash is a symbolic link. Clean this item in Finder instead.")
            os.makedirs(trash, mode=0o700, exist_ok=True)
            trash_fd = os.open(trash, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
            try:
                if sys.platform != "darwin":
                    raise OSError("Move to Trash is only supported on macOS.")
                libc = ctypes.CDLL("/usr/lib/libSystem.B.dylib", use_errno=True)
                rename = libc.renameatx_np
                rename.argtypes = [ctypes.c_int, ctypes.c_char_p, ctypes.c_int, ctypes.c_char_p, ctypes.c_uint]
                rename.restype = ctypes.c_int
                dest = os.fsencode(name)
                for _ in range(10):
                    # RENAME_EXCL refuses to overwrite existing files or dangling symlinks.
                    if rename(with_parent, os.fsencode(name), trash_fd, dest, 0x00000004) == 0:
                        break
                    error = ctypes.get_errno()
                    if error != errno.EEXIST:
                        raise OSError(error, os.strerror(error))
                    dest = os.fsencode(secrets.token_hex(16) + " ") + os.fsencode(name)[:180]
                else:
                    raise OSError("Couldn't find an unused name in the Trash. Try again.")
            finally:
                os.close(trash_fd)
        elif stat.S_ISDIR(s.st_mode):
            if not shutil.rmtree.avoids_symlink_attacks:
                raise OSError("Safe recursive deletion is unavailable. Use Finder instead.")
            shutil.rmtree(name, dir_fd=with_parent)
        else:
            os.unlink(name, dir_fd=with_parent)
        return True
    finally:
        os.close(with_parent)


def delete_item(item, to_trash):
    if item.get("kind") == "manual":
        return False, "This one has to be cleaned from inside the app. Use the button on the item."
    if item.get("kind") == "docker":
        dk = docker_bin()
        if not dk:
            return False, "Docker isn't available."
        t, ref = item["dtype"], item["ref"]
        cmd = {"container": [dk, "rm", ref], "image": [dk, "rmi", ref],
               "volume": [dk, "volume", "rm", ref], "buildcache": [dk, "builder", "prune", "-af"]}.get(t)
        if not cmd:
            return False, "Unknown Docker item."
        r = run(cmd, timeout=300)
        if r is None:
            return False, "Docker didn't respond."
        if r.returncode != 0:
            return False, (r.stderr or r.stdout).strip().splitlines()[-1][:200] if (r.stderr or r.stdout).strip() else "Docker refused."
        return True, ""

    errors = []
    use_trash = to_trash or item.get("trashOnly") or any(
        APP_BUNDLE.fullmatch(os.path.normpath(p)) for p in item["paths"])
    identities = item.get("_identities", {})
    # Validate the whole group before changing any of its files.
    for p in item["paths"]:
        try:
            if not is_path_allowed(p) or p not in identities or path_identity(p) != identities[p]:
                return False, "This item changed or is protected. Rescan before cleaning it."
            if os.path.commonpath([os.path.realpath(p), os.path.join(HOME, ".Trash")]) == os.path.join(HOME, ".Trash"):
                return False, "Empty the Trash in Finder after reviewing its contents."
        except OSError:
            return False, "This item is no longer available. Rescan before cleaning it."
    for p in item["paths"]:
        if not is_path_allowed(p):
            errors.append("Blocked a protected path: %s" % tilde(p))
            continue
        if not os.path.lexists(p):
            continue
        try:
            ok = remove_path(p, identities[p], use_trash)
            if not ok:
                errors.append("Some files in %s couldn't be removed." % tilde(p))
        except PermissionError:
            errors.append("macOS blocked access to %s. Check Mac Sweep's Files and Folders or Full Disk Access permissions in System Settings." % tilde(p))
        except OSError as exc:
            errors.append("%s: %s" % (tilde(p), exc.strerror or exc))
    if not errors and item.get("pruneRepo"):
        run(["git", "-C", item["pruneRepo"], "worktree", "prune"], timeout=30)
    return (not errors), " ".join(errors)


def disk_info():
    try:
        u = shutil.disk_usage(HOME)
        return {"total": u.total, "used": u.used, "free": u.free}
    except OSError:
        return {"total": 0, "used": 0, "free": 0}


# --------------------------------------------------------------------------
# HTTP
# --------------------------------------------------------------------------

SCAN = Scan()


class LocalServer(ThreadingHTTPServer):
    daemon_threads = True

    def __init__(self, address, handler):
        self.slots = threading.BoundedSemaphore(16)
        super().__init__(address, handler)

    def server_bind(self):
        socketserver.TCPServer.server_bind(self)
        self.server_name, self.server_port = self.socket.getsockname()[:2]

    def process_request(self, request, client_address):
        if not self.slots.acquire(blocking=False):
            self.shutdown_request(request)
            return
        try:
            super().process_request(request, client_address)
        except Exception:
            self.slots.release()
            raise

    def process_request_thread(self, request, client_address):
        try:
            request.settimeout(10)
            super().process_request_thread(request, client_address)
        finally:
            self.slots.release()


class Handler(BaseHTTPRequestHandler):
    server_version = "MacSweep/1.1"

    def log_message(self, fmt, *args):
        pass

    def _host_ok(self):
        port = self.server.server_port
        return self.headers.get("Host") in ("127.0.0.1:%d" % port, "localhost:%d" % port)

    def _send(self, code, body, ctype="application/json"):
        data = body if isinstance(body, bytes) else json.dumps(body).encode()
        self.send_response(code)
        self.send_header("Content-Type", ctype)
        self.send_header("Cache-Control", "no-store")
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header("X-Frame-Options", "DENY")
        self.send_header("Referrer-Policy", "no-referrer")
        self.send_header("Content-Security-Policy", "default-src 'none'; script-src 'nonce-%s'; "
                         "style-src 'unsafe-inline'; img-src 'self' data:; connect-src 'self'; "
                         "frame-ancestors 'none'; base-uri 'none'; form-action 'none'" % NONCE)
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        try:
            self.wfile.write(data)
        except (BrokenPipeError, ConnectionResetError):
            pass

    def _auth(self):
        origin = self.headers.get("Origin")
        expected = "http://" + (self.headers.get("Host") or "")
        return (self._host_ok() and secrets.compare_digest(self.headers.get("X-Sweep-Token", "").encode(), TOKEN.encode())
                and (not origin or origin == expected)
                and self.headers.get("Sec-Fetch-Site", "none") in ("none", "same-origin"))

    def do_GET(self):
        if not self._host_ok():
            return self._send(403, {"error": "forbidden"})
        path = urlparse(self.path).path
        if path in ("/", "/index.html"):
            with open(os.path.join(HERE, "ui.html"), "rb") as fh:
                html = fh.read().replace(b"__SWEEP_NONCE__", NONCE.encode())
            return self._send(200, html, "text/html; charset=utf-8")
        if path == "/api/state":
            if not self._auth():
                return self._send(403, {"error": "forbidden"})
            return self._send(200, SCAN.snapshot())
        self._send(404, {"error": "not found"})

    def do_POST(self):
        if not self._auth():
            return self._send(403, {"error": "forbidden"})
        path = urlparse(self.path).path
        if self.headers.get("Transfer-Encoding"):
            return self._send(400, {"error": "Chunked requests are not supported."})
        try:
            length = int(self.headers.get("Content-Length") or 0)
            if length < 0 or length > 16384:
                return self._send(413, {"error": "Request is too large."})
            body = json.loads(self.rfile.read(length) or b"{}")
        except (ValueError, RecursionError, socket.timeout):
            return self._send(400, {"error": "Invalid JSON request."})
        if not isinstance(body, dict):
            return self._send(400, {"error": "Expected a JSON object."})
        if "id" in body and (not isinstance(body["id"], str) or len(body["id"]) > 100):
            return self._send(400, {"error": "Invalid item ID."})
        if "trash" in body and not isinstance(body["trash"], bool):
            return self._send(400, {"error": "Invalid Trash option."})
        if "acknowledged" in body and not isinstance(body["acknowledged"], bool):
            return self._send(400, {"error": "Invalid confirmation."})
        if path == "/api/scan":
            ok = SCAN.start()
            return self._send(200 if ok else 409, {"ok": ok, "error": "" if ok else "A scan or cleanup is already running."})
        if not SCAN.operation_lock.acquire(blocking=False):
            return self._send(409, {"ok": False, "error": "Wait for the current scan or cleanup to finish."})
        try:
            return self._post(path, body)
        except Exception as exc:
            sys.stderr.write("request %s failed: %r\n" % (path, exc))
            return self._send(500, {"ok": False, "error": "The operation failed. Rescan and try again; see MacSweep.log for details."})
        finally:
            SCAN.operation_lock.release()

    def _post(self, path, body):
        if path == "/api/delete":
            iid = body.get("id")
            with SCAN.lock:
                item = SCAN.items.get(iid)
            if not item:
                return self._send(404, {"ok": False, "error": "This item is out of date. Rescan and try again."})
            if item.get("risk") == "risky" and body.get("acknowledged") is not True:
                return self._send(400, {"ok": False, "error": "Confirm the warning before removing a risky item."})
            before = disk_info()["free"]
            ok, err = delete_item(item, body.get("trash", True))
            if ok:
                with SCAN.lock:
                    SCAN.items.pop(iid, None)
            return self._send(200, {"ok": ok, "error": err, "freed": max(0, disk_info()["free"] - before),
                                    "disk": disk_info()})
        if path == "/api/docker/start":
            if sys.platform == "darwin":
                run(["open", "-a", "Docker"], timeout=10)
            return self._send(200, {"ok": True})
        if path == "/api/reveal":
            with SCAN.lock:
                item = SCAN.items.get(body.get("id"))
            if item and item.get("paths") and sys.platform == "darwin":
                run(["open", "-R", item["paths"][0]], timeout=10)
            return self._send(200, {"ok": True})
        if path == "/api/action":
            with SCAN.lock:
                item = SCAN.items.get(body.get("id"))
            act = (item or {}).get("action") or {}
            if sys.platform == "darwin" and act.get("type") == "app":
                run(["open", "-a", act["target"]], timeout=10)
            elif sys.platform == "darwin" and act.get("type") == "url" and act.get("target", "").startswith("x-apple.systempreferences:"):
                run(["open", act["target"]], timeout=10)
            return self._send(200, {"ok": bool(act)})
        if path == "/api/quit":
            self._send(200, {"ok": True})
            threading.Thread(target=self.server.shutdown, daemon=True).start()
            return
        self._send(404, {"error": "not found"})


def main():
    if sys.version_info < (3, 11):
        sys.exit("Mac Sweep needs Python 3.11 or later. The packaged app includes it.")
    try:
        port = int(os.environ.get("MACSWEEP_PORT", "8765"))
        if not 0 <= port <= 65535:
            raise ValueError()
    except ValueError:
        sys.exit("MACSWEEP_PORT must be a number between 0 and 65535.")
    state_dir = os.path.join(HOME, "Library", "Application Support", "MacSweep")
    os.makedirs(state_dir, mode=0o700, exist_ok=True)
    lock_fd = os.open(os.path.join(state_dir, "server.lock"), os.O_CREAT | os.O_RDWR | os.O_NOFOLLOW, 0o600)
    os.fchmod(lock_fd, 0o600)
    lock = os.fdopen(lock_fd, "r+")
    try:
        fcntl.flock(lock.fileno(), fcntl.LOCK_EX | fcntl.LOCK_NB)
    except BlockingIOError:
        for _ in range(20):
            lock.seek(0)
            try:
                saved = json.loads(lock.read())
            except ValueError:
                saved = {}
            if (isinstance(saved, dict) and isinstance(saved.get("port"), int)
                    and 0 < saved["port"] <= 65535 and isinstance(saved.get("token"), str)
                    and re.fullmatch(r"[0-9a-f]{32}", saved["token"])):
                if os.environ.get("MACSWEEP_NO_BROWSER") != "1":
                    webbrowser.open("http://127.0.0.1:%d/#%s" % (saved["port"], saved["token"]))
                return
            time.sleep(0.1)
        sys.exit("Mac Sweep is still starting. Try again in a moment.")
    server = None
    for p in range(port, min(port + 20, 65536)):
        try:
            server = LocalServer(("127.0.0.1", p), Handler)
            port = server.server_port
            break
        except OSError:
            continue
    if server is None:
        sys.exit("No free port found.")
    lock.seek(0)
    lock.truncate()
    lock.write(json.dumps({"port": port, "token": TOKEN}))
    lock.flush()
    url = "http://127.0.0.1:%d/#%s" % (port, TOKEN)
    print("Mac Sweep is running on port %d  (Ctrl+C to stop)" % port, flush=True)
    SCAN.start()
    if os.environ.get("MACSWEEP_NO_BROWSER") != "1":
        threading.Timer(0.6, lambda: webbrowser.open(url)).start()
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        server.server_close()
        lock.close()


if __name__ == "__main__":
    main()

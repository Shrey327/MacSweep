#!/usr/bin/env python3
"""Build with macOS Command Line Tools; no system Python is required by recipients."""
import hashlib
import os
from pathlib import Path
import plistlib
import re
import shutil
import subprocess
import sys
import tempfile

ROOT = Path(__file__).resolve().parent.parent
VERSION = "3.14.10"
SHA256 = "286c7018aa2730f6747ca433dccdc2b31be45f078a9ea0ffa44d5f06368fd2d7"
PYTHON_PREFIX = "/Library/Frameworks/Python.framework/"
MAGIC = {b"\xcf\xfa\xed\xfe", b"\xfe\xed\xfa\xcf", b"\xca\xfe\xba\xbe", b"\xca\xfe\xba\xbf"}


def run(*args, **kwargs):
    return subprocess.run([str(a) for a in args], check=True, **kwargs)


def output(*args):
    return run(*args, capture_output=True, text=True).stdout


def main():
    if sys.platform != "darwin":
        sys.exit("Build on macOS with Xcode Command Line Tools installed.")
    if len(sys.argv) != 1:
        sys.exit("Usage: ./build_app.sh (outputs dist/, never overwrites an installed app)")
    cache = ROOT / ".build"
    cache.mkdir(exist_ok=True)
    downloads = cache / "downloads"
    downloads.mkdir(exist_ok=True)
    pkg = downloads / ("python-%s-macos11.pkg" % VERSION)
    if not pkg.exists():
        partial = pkg.with_suffix(".partial")
        run("curl", "--fail", "--location", "--retry", "2", "--connect-timeout", "20",
            "https://www.python.org/ftp/python/%s/%s" % (VERSION, pkg.name), "-o", partial)
        partial.replace(pkg)
    if hashlib.sha256(pkg.read_bytes()).hexdigest() != SHA256:
        sys.exit("Python installer checksum mismatch. Remove %s and retry." % pkg)
    dist = ROOT / "dist"
    dist.mkdir(exist_ok=True)
    identity = os.environ.get("MACSWEEP_SIGN_IDENTITY", "-")
    # Ad hoc identities have no Team ID for hardened runtime library validation.
    sign_options = ["--options", "runtime"] if identity != "-" else []
    with tempfile.TemporaryDirectory(prefix="release-", dir=cache) as temp:
        work = Path(temp)
        expanded = work / "python"
        run("pkgutil", "--expand-full", pkg, expanded)
        app = work / "Mac Sweep.app"
        contents = app / "Contents"
        resources = contents / "Resources"
        macos = contents / "MacOS"
        frameworks = contents / "Frameworks"
        resources.mkdir(parents=True)
        macos.mkdir()
        frameworks.mkdir()
        shutil.copy2(ROOT / "app/Info.plist", contents)
        (contents / "Info.plist").chmod(0o644)
        for src in ("app/AppIcon.icns", "server.py", "ui.html", "README.md"):
            shutil.copy2(ROOT / src, resources)
            (resources / Path(src).name).chmod(0o644)
        framework = frameworks / "Python.framework"
        shutil.copytree(expanded / "Python_Framework.pkg/Payload", framework, symlinks=True)
        # Omit GUI/development tools; the app uses the interpreter and standard library.
        version = framework / "Versions/3.14"
        for relative in ("Frameworks", "include", "share"):
            shutil.rmtree(version / relative)
        for path in (version / "bin").iterdir():
            if path.name != "python3.14":
                path.unlink()
        for path in sorted(framework.rglob("*"), key=lambda p: len(p.parts), reverse=True):
            if path.is_symlink():
                if not path.exists():
                    path.unlink()
            elif path.is_dir() and path.name in ("_CodeSignature", "__pycache__", "test", "tests", "tkinter", "idlelib", "turtledemo", "ensurepip"):
                shutil.rmtree(path)
        for path in (version / "lib/python3.14/lib-dynload").glob("_tkinter*"):
            path.unlink()
        binaries = []
        for path in framework.rglob("*"):
            if path.is_symlink() or not path.is_file():
                continue
            with path.open("rb") as file:
                if file.read(4) not in MAGIC:
                    continue
            binaries.append(path)
            args = []
            for dep in set(re.findall(r"^\s+(\S+) \(compatibility", output("otool", "-L", path), re.M)):
                if dep.startswith(PYTHON_PREFIX):
                    target = framework / dep[len(PYTHON_PREFIX):]
                    if not target.exists():
                        sys.exit("Missing bundled dependency: " + dep)
                    relative = os.path.relpath(target, path.parent)
                    args += ["-change", dep, "@loader_path/" + relative]
            ids = output("otool", "-D", path)
            if PYTHON_PREFIX in ids:
                args += ["-id", "@rpath/Python.framework/" + str(path.relative_to(framework))]
            if args:
                run("install_name_tool", *args, path, stderr=subprocess.DEVNULL)
        run("clang", "-arch", "arm64", "-arch", "x86_64", "-mmacosx-version-min=11.0",
            "-fobjc-arc", "-framework", "Cocoa", ROOT / "app/Launcher.m", "-o", macos / "MacSweep")
        for path in binaries:
            arches = output("lipo", "-archs", path).split()
            if not {"arm64", "x86_64"}.issubset(arches):
                sys.exit("Runtime is not universal: %s" % path)
            for minimum in re.findall(r"\bminos\s+([0-9.]+)", output("otool", "-l", path)):
                if tuple(int(n) for n in minimum.split(".")[:2]) > (11, 0):
                    sys.exit("Runtime needs newer than macOS 11: %s" % path)
            if PYTHON_PREFIX in output("otool", "-L", path):
                sys.exit("Unrelocated runtime dependency: %s" % path)
            run("codesign", "--force", "--sign", identity, *sign_options, path, stderr=subprocess.DEVNULL)
        for nested in framework.rglob("*.app"):
            run("codesign", "--force", "--sign", identity, *sign_options, nested)
        run("codesign", "--force", "--sign", identity, *sign_options, framework)
        run("codesign", "--force", "--sign", identity, *sign_options, app)
        run("codesign", "--verify", "--deep", "--strict", app)
        runtime = version / "bin/python3.14"
        run(runtime, "-I", "-B", "-c", "import json, socket, fcntl, subprocess, shutil; print('Bundled runtime:', __import__('sys').version)")
        run(runtime, "-I", "-B", ROOT / "tests/test_server.py")
        bundle_version = plistlib.loads((contents / "Info.plist").read_bytes())["CFBundleShortVersionString"]
        archive = work / ("MacSweep-%s-universal.zip" % bundle_version)
        run("ditto", "-c", "-k", "--sequesterRsrc", "--keepParent", app, archive)
        target = dist / app.name
        if target.exists():
            if target.is_symlink():
                sys.exit("Refusing to replace a symbolic link at " + str(target))
            shutil.rmtree(target)
        shutil.move(str(app), target)
        archive.replace(dist / archive.name)
        shutil.copy2(ROOT / "README.md", dist / "READ-ME.md")
        archive = dist / archive.name
        (dist / "SHA256SUMS.txt").write_text(hashlib.sha256(archive.read_bytes()).hexdigest() + "  " + archive.name + "\n")
        print("\nBuilt: %s\nShare: %s\nSigning: %s" % (target, archive, identity if identity != "-" else "ad hoc (not notarized)"))


if __name__ == "__main__":
    main()

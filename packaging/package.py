"""Build release archives from locked Cargo builds. Run from the workspace root."""

import json
import platform
import plistlib
import re
import shutil
import subprocess
import sys
import tarfile
import tomllib
from pathlib import Path

assets = Path("crates/sshore/assets")
stage = Path("target/package-sshore")
dist = Path("dist")
version = tomllib.loads(Path("Cargo.toml").read_text())["workspace"]["package"]["version"]


def run(*args):
    subprocess.run(args, check=True)


def output(*args):
    return subprocess.check_output(args, encoding="utf-8").strip()


def notices(target, destination):
    metadata = json.loads(output("cargo", "metadata", "--locked", "--format-version", "1",
                                 "--filter-platform", target))
    texts = {}
    packages = []
    for package in metadata["packages"]:
        if package["id"] in metadata["workspace_members"]:
            continue
        name = f"{package['name']} {package['version']}"
        packages.append(f"{name} • {package['license'] or 'see license text'}")
        root = Path(package["manifest_path"]).parent
        for path in sorted(root.iterdir()):
            if path.is_file() and path.name.lower().startswith(("license", "licence", "notice", "copying")):
                text = path.read_text(encoding="utf-8-sig", errors="replace").strip()
                texts.setdefault(text, []).append(name)
    for name, path in [("Adwaita Sans", "AdwaitaSans-LICENSE.txt"), ("Hack", "Hack-LICENSE.txt"),
                       ("Lucide", "icons/LICENSE")]:
        texts[(assets / path).read_text(encoding="utf-8")] = [name]
    with (destination / "THIRD-PARTY.txt").open("w", encoding="utf-8") as f:
        print("Cargo dependencies and bundled assets", *packages, sep="\n", file=f)
        for text, names in texts.items():
            print("\n" + ", ".join(names), text, sep="\n\n", file=f)


def macos(app):
    contents = app / "Contents"
    resources = contents / "Resources"
    resources.mkdir(parents=True)
    (contents / "MacOS").mkdir()
    exe = contents / "MacOS/sshore"
    run("lipo", "-create", "target/x86_64-apple-darwin/release/sshore",
        "target/aarch64-apple-darwin/release/sshore", "-output", exe)
    run("lipo", "-verify_arch", "arm64", "x86_64", exe)
    icons = stage / "sshore.iconset"
    icons.mkdir()
    for size in (16, 32, 128, 256, 512):
        for scale in (1, 2):
            suffix = "@2x" if scale == 2 else ""
            run("rsvg-convert", "-w", str(size * scale), "-o",
                icons / f"icon_{size}x{size}{suffix}.png", assets / "app/sshore.svg")
    run("iconutil", "-c", "icns", icons, "-o", resources / "sshore.icns")
    (contents / "Info.plist").write_bytes(plistlib.dumps({
        "CFBundleIdentifier": "com.github.JeremyMoeglich.sshore",
        "CFBundleName": "sshore", "CFBundleExecutable": "sshore", "CFBundlePackageType": "APPL",
        "CFBundleIconFile": "sshore.icns", "CFBundleVersion": version,
        "CFBundleShortVersionString": version, "NSHighResolutionCapable": True,
    }))
    return resources, exe


def package(tag):
    if not re.fullmatch(r"\d+\.\d+\.\d+", version) or tag != f"v{version}":
        sys.exit(f"Expected tag v{version}, got {tag}")
    target = output("rustc", "-vV").split("host: ")[1].splitlines()[0]
    system = platform.system()
    arch = {"x86_64": "x64", "aarch64": "arm64"}[target.split("-")[0]]
    name = f"sshore-{version}"
    if stage.exists():
        shutil.rmtree(stage)
    stage.mkdir(parents=True)
    dist.mkdir(exist_ok=True)
    if system == "Darwin":
        app = stage / "sshore.app"
        destination, exe = macos(app)
    else:
        destination = stage
        exe = stage / ("sshore.exe" if system == "Windows" else "sshore")
        shutil.copy2(Path("target/release") / exe.name, exe)
    if output(exe.resolve(), "--version") != f"sshore {version}":
        sys.exit("Wrong version in packaged executable")
    for doc in ("LICENSE-APACHE", "LICENSE-MIT", "README.md", "docs/completions.md"):
        shutil.copy(doc, destination)
    notices(target, destination)
    if system == "Linux":
        for path in (assets / "app/sshore.desktop", assets / "app/sshore.svg", Path("packaging/install.sh")):
            shutil.copy(path, stage)
        shutil.copytree(assets / "completions", stage / "completions")
        with tarfile.open(dist / f"{name}-linux-{arch}.tar.gz", "w:gz") as archive:
            archive.add(stage, arcname=name)
    elif system == "Windows":
        shutil.make_archive(str(dist / f"{name}-windows-{arch}-portable"), "zip", stage)
        run(shutil.which("ISCC.exe") or r"C:\Program Files (x86)\Inno Setup 6\ISCC.exe", f"/DVersion={version}", "packaging/windows.iss")
    elif system == "Darwin":
        run("codesign", "--force", "--sign", "-", app)
        run("codesign", "--verify", "--strict", app)
        run("ditto", "-c", "-k", "--keepParent", app, dist / f"{name}-macos-universal.zip")
    else:
        sys.exit(f"Unsupported system {system}")


if __name__ == "__main__":
    package(sys.argv[1])

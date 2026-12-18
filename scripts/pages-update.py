"""Prepare and verify the Cloudflare Pages feed for a released Tosya module."""

import argparse
import hashlib
import json
import os
import shutil
import subprocess
import time
import urllib.error
import urllib.request
import zipfile
from pathlib import Path
from string import Template


BASE = "https://tosyaupdates.rouyashiki.org"
FEED = f"{BASE}/update.json"
PAYLOAD = Path("pages-payload")


def fetch(url: str) -> bytes:
    request = urllib.request.Request(
        url,
        headers={
            "User-Agent": "Tosya-CI/1.0 (+https://github.com/Rouyashiki/Tosya)",
            "Cache-Control": "no-cache",
        },
    )
    with urllib.request.urlopen(request, timeout=20) as response:
        return response.read()


def published_version() -> int:
    try:
        data = fetch(f"{FEED}?check={time.time_ns()}")
    except urllib.error.HTTPError as error:
        if error.code == 404:
            return 0
        raise
    code = json.loads(data)["versionCode"]
    if type(code) is not int or code <= 0:
        raise SystemExit("Published update.json has an invalid versionCode")
    return code


def prepare() -> None:
    version = os.environ["VERSION"]
    code = int(os.environ["VERSION_CODE"])
    current = published_version()
    print(f"Published versionCode: {current}, release: {code}")
    if code <= current:
        print("Skipping a release that is already published or superseded.")
        return

    package = Path("dist") / f"Tosya-{version}-all-kmi-arm64.zip"
    if not 0 < package.stat().st_size <= 25 * 1024 * 1024:
        raise SystemExit("Module ZIP must be nonempty and fit the Pages 25 MiB file limit")
    digest = hashlib.sha256(package.read_bytes()).hexdigest()
    checksums = package.with_name("SHA256SUMS")
    if checksums.read_text(encoding="utf-8").strip() != f"{digest}  {package.name}":
        raise SystemExit("Release checksum does not match the module ZIP")
    with zipfile.ZipFile(package) as archive:
        lines = archive.read("module.prop").decode().splitlines()
    props = dict(line.split("=", 1) for line in lines if "=" in line)
    expected = {"id": "tosya", "version": version, "versionCode": str(code), "updateJson": FEED}
    for key, value in expected.items():
        if props.get(key) != value:
            raise SystemExit(f"Released module.prop has an unexpected {key}")

    repo = f'{os.environ["GITHUB_SERVER_URL"]}/{os.environ["GITHUB_REPOSITORY"]}'
    sha = os.environ["GITHUB_SHA"]
    changes = subprocess.check_output(
        ["git", "log", "-1", "--format=%B", sha], encoding="utf-8"
    ).strip()
    changelog = (
        f"# Tosya {version}\n\n"
        f'- [Release]({repo}/releases/tag/{os.environ["RELEASE_TAG"]})\n'
        f"- [Commit]({repo}/commit/{sha})\n"
        f"- SHA-256: `{digest}`\n\n"
        f"## Changes\n\n{changes}\n"
    )
    metadata = {
        "version": version,
        "versionCode": code,
        "zipUrl": f"{BASE}/{package.name}",
        "changelog": f"{BASE}/changelog.md",
    }
    shutil.copytree("pages", PAYLOAD)
    for asset in (package, checksums, Path("module/icon.png")):
        shutil.copyfile(asset, PAYLOAD / asset.name)
    index = PAYLOAD / "index.html"
    html = Template(index.read_text(encoding="utf-8")).substitute(
        version=version, zip_name=package.name
    )
    index.write_text(html, encoding="utf-8")
    (PAYLOAD / "changelog.md").write_text(changelog, encoding="utf-8")
    (PAYLOAD / "update.json").write_text(json.dumps(metadata, indent=2) + "\n", encoding="utf-8")
    with open(os.environ["GITHUB_OUTPUT"], "a", encoding="utf-8") as output:
        print("publish=true", file=output)


def verify() -> None:
    if os.environ["PAGES_ENVIRONMENT"] != "production":
        raise SystemExit("Set the tosyaupdates Pages production branch to main")
    metadata = json.loads((PAYLOAD / "update.json").read_bytes())
    for attempt in range(6):
        try:
            if json.loads(fetch(f"{FEED}?check={time.time_ns()}")) == metadata:
                for url in (metadata["zipUrl"], metadata["changelog"], f"{BASE}/SHA256SUMS"):
                    if fetch(url) != (PAYLOAD / url.rsplit("/", 1)[1]).read_bytes():
                        raise ValueError(f"Published file differs from release: {url}")
                print(f"Verified {FEED} and all release files")
                return
            print("Waiting for the new update.json")
        except (OSError, ValueError) as error:
            print(f"Waiting for the public update feed: {error}")
        if attempt < 5:
            time.sleep(5)
    raise SystemExit("The public feed does not match the deployed release")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("command", choices=("prepare", "verify"))
    if parser.parse_args().command == "prepare":
        prepare()
    else:
        verify()

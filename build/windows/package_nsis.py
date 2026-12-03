"""Prepare and verify the shared Windows installer payload."""

import argparse
import hashlib
import json
import os
import platform
import re
import shutil
import struct
import subprocess
import tarfile
import urllib.request
import uuid
import zipfile
from pathlib import Path

BUILD = Path(__file__).resolve().parent
ROOT = BUILD.parents[1]
MACHINES = {"amd64": 0x8664, "arm64": 0xAA64}
LOCK = json.loads((BUILD / "network-components.lock.json").read_text(encoding="utf-8"))
DEPENDENCY_PATHS = (
    "wintun.dll",
    "mihomo/mihomo.exe",
    "network-components.json",
    "third-party/NOTICE.txt",
    "third-party/Wintun-LICENSE.txt",
    "third-party/mihomo-LICENSE.txt",
    "third-party/mihomo-source.tar.gz",
)
PAYLOAD_PATHS = ("soha-app.exe", "soha-app-service.exe", "soha-app-installer.exe") + DEPENDENCY_PATHS


def digest(path):
    with path.open("rb") as file:
        return hashlib.file_digest(file, "sha256").hexdigest()


def require_digest(path, expected):
    actual = digest(path)
    if actual != expected:
        raise ValueError(f"{path.name}: expected SHA256 {expected}, got {actual}")


def download(url, path, expected):
    with urllib.request.urlopen(url, timeout=120) as response, path.open("wb") as out:
        if not response.url.startswith("https://"):
            raise ValueError(f"{path.name}: download redirected outside HTTPS")
        shutil.copyfileobj(response, out)
    require_digest(path, expected)


def extract(archive, member, destination):
    with archive.open(member) as source, destination.open("wb") as target:
        shutil.copyfileobj(source, target)


def verify_pe(path, arch, signed=None):
    with path.open("rb") as file:
        if file.read(2) != b"MZ":
            raise ValueError(f"{path.name}: missing DOS header")
        file.seek(0x3C)
        file.seek(struct.unpack("<I", file.read(4))[0])
        if file.read(4) != b"PE\x00\x00":
            raise ValueError(f"{path.name}: missing PE header")
        machine = struct.unpack("<H", file.read(2))[0]
        if machine != MACHINES[arch]:
            raise ValueError(f"{path.name}: expected {arch}, got PE machine {machine:#x}")
        file.seek(18, os.SEEK_CUR)
        if struct.unpack("<H", file.read(2))[0] != 0x20B:
            raise ValueError(f"{path.name}: missing PE32+ optional header")
        file.seek(110 + 4 * 8, os.SEEK_CUR)
        offset, size = struct.unpack("<II", file.read(8))
        if signed is not None and bool(offset and size) != signed:
            raise ValueError(f"{path.name}: unexpected Authenticode certificate table")


def component_metadata(arch):
    wintun, mihomo = LOCK["wintun"], LOCK["mihomo"]
    return {
        "architecture": arch,
        "wintunVersion": wintun["version"],
        "wintunSHA256": wintun[arch],
        "mihomoVersion": mihomo[arch]["version"],
        "mihomoSHA256": mihomo[arch]["binarySHA256"],
    }


def notice():
    wintun, mihomo = LOCK["wintun"], LOCK["mihomo"]
    source = mihomo["sourceCommit"]
    return (
        f'Wintun {wintun["version"]} from WireGuard LLC\n'
        'The signed DLL is distributed unchanged under Wintun-LICENSE.txt.\n'
        f'Upstream archive: {wintun["url"]}\n'
        'Source: https://git.zx2c4.com/wintun/\n\n'
        f'mihomo {mihomo["tag"]} from MetaCubeX\n'
        'The executable is distributed unchanged under the GNU GPL v3.\n'
        'See mihomo-LICENSE.txt and the included mihomo-source.tar.gz for source,\n'
        'dependency declarations and upstream build instructions.\n'
        f'Upstream release: https://github.com/MetaCubeX/mihomo/releases/tag/{mihomo["tag"]}\n'
        f'Corresponding source: https://github.com/MetaCubeX/mihomo/tree/{source}\n'
    )


def prepare(stage, arch):
    wintun, mihomo = LOCK["wintun"], LOCK["mihomo"]
    source = mihomo["sourceCommit"]
    release = f'https://github.com/MetaCubeX/mihomo/releases/download/{mihomo["tag"]}'
    (stage / "mihomo").mkdir()
    (stage / "third-party").mkdir()
    wintun_zip, mihomo_zip = stage / "wintun.zip", stage / "mihomo.zip"
    source_archive = stage / "third-party/mihomo-source.tar.gz"
    download(wintun["url"], wintun_zip, wintun["archiveSHA256"])
    download(f'{release}/{mihomo[arch]["asset"]}-{mihomo["tag"]}.zip',
             mihomo_zip, mihomo[arch]["archiveSHA256"])
    download(f"https://codeload.github.com/MetaCubeX/mihomo/tar.gz/{source}",
             source_archive, mihomo["sourceArchiveSHA256"])
    with zipfile.ZipFile(wintun_zip) as archive:
        extract(archive, f"wintun/bin/{arch}/wintun.dll", stage / "wintun.dll")
        extract(archive, "wintun/LICENSE.txt", stage / "third-party/Wintun-LICENSE.txt")
    with zipfile.ZipFile(mihomo_zip) as archive:
        extract(archive, f'{mihomo[arch]["asset"]}.exe', stage / "mihomo/mihomo.exe")
    with tarfile.open(source_archive) as archive:
        with archive.extractfile(f"mihomo-{source}/LICENSE") as source_file:
            (stage / "third-party/mihomo-LICENSE.txt").write_bytes(source_file.read())
    wintun_zip.unlink()
    mihomo_zip.unlink()
    (stage / "network-components.json").write_text(
        json.dumps(component_metadata(arch), indent=2) + "\n", encoding="utf-8")
    (stage / "third-party/NOTICE.txt").write_text(notice(), encoding="utf-8")


def verify_components(stage, arch):
    expected = component_metadata(arch)
    actual = json.loads((stage / "network-components.json").read_text(encoding="utf-8"))
    if actual != expected:
        raise ValueError("network component manifest does not match pinned release")
    for file in DEPENDENCY_PATHS:
        if not (stage / file).is_file() or not (stage / file).stat().st_size:
            raise ValueError(f"missing network component: {file}")
    require_digest(stage / "wintun.dll", expected["wintunSHA256"])
    require_digest(stage / "mihomo/mihomo.exe", expected["mihomoSHA256"])
    require_digest(stage / "third-party/mihomo-source.tar.gz", LOCK["mihomo"]["sourceArchiveSHA256"])
    for name, expected_hash in {
        "Wintun-LICENSE.txt": LOCK["wintun"]["licenseSHA256"],
        "mihomo-LICENSE.txt": LOCK["mihomo"]["licenseSHA256"],
    }.items():
        require_digest(stage / "third-party" / name, expected_hash)
    if notice() != (stage / "third-party/NOTICE.txt").read_text(encoding="utf-8"):
        raise ValueError("third-party notice does not match pinned releases")
    verify_pe(stage / "wintun.dll", arch, signed=True)
    verify_pe(stage / "mihomo/mihomo.exe", arch, signed=False)
    if os.name == "nt":
        command = """
$ErrorActionPreference = 'Stop'
$sig = Get-AuthenticodeSignature -LiteralPath $env:SOHA_PACKAGE_WINTUN
if ($sig.Status -ne 'Valid' -or $sig.SignerCertificate.Subject -notmatch 'CN=WireGuard LLC(?:,|$)') {
  throw "Wintun signature validation failed: $($sig.Status)"
}
"""
        subprocess.run(["pwsh", "-NoProfile", "-Command", command], check=True,
                       env={**os.environ, "SOHA_PACKAGE_WINTUN": str(stage / "wintun.dll")})
        host = platform.machine().lower()
        if host in (arch, {"amd64": "x86_64", "arm64": "aarch64"}[arch]):
            line = subprocess.check_output([str(stage / "mihomo/mihomo.exe"), "-v"],
                                           text=True, timeout=30).splitlines()[0]
            if line != expected["mihomoVersion"]:
                raise ValueError(f"mihomo version banner mismatch: {line}")


def verify_release_binaries(binary_dir, policy):
    command = """
$ErrorActionPreference = 'Stop'
$expected = $env:SOHA_PACKAGE_SIGNING_STATUS
$thumbprint = $null
foreach ($name in 'soha-app.exe', 'soha-app-service.exe') {
  $sig = Get-AuthenticodeSignature -LiteralPath (Join-Path $env:SOHA_PACKAGE_BINARY_DIR $name)
  if ($sig.Status -ne $expected) { throw "$name signature is $($sig.Status)" }
  if ($expected -eq 'Valid' -and $thumbprint -and $sig.SignerCertificate.Thumbprint -ne $thumbprint) {
    throw 'Application and service signers differ'
  }
  $thumbprint = $sig.SignerCertificate.Thumbprint
}
"""
    subprocess.run(["pwsh", "-NoProfile", "-Command", command], check=True,
                   env={**os.environ, "SOHA_PACKAGE_BINARY_DIR": str(binary_dir),
                        "SOHA_PACKAGE_SIGNING_STATUS": policy})


def stage_payload(stage, arch, binary_dir, signing_status):
    verify_components(stage, arch)
    if signing_status:
        verify_release_binaries(binary_dir, signing_status)
    for file in PAYLOAD_PATHS[:2]:
        verify_pe(binary_dir / file, arch)
        shutil.copyfile(binary_dir / file, stage / file)
    subprocess.run(["go", "build", "-trimpath", "-buildvcs=false", "-ldflags", "-s -w",
                    "-o", str(stage / "soha-app-installer.exe"), "./build/windows/installer"],
                   cwd=ROOT, check=True, env={**os.environ, "GOOS": "windows", "GOARCH": arch, "CGO_ENABLED": "0"})
    verify_pe(stage / "soha-app-installer.exe", arch)
    (stage / "payload.json").write_text(
        json.dumps({file: digest(stage / file) for file in PAYLOAD_PATHS}, indent=2) + "\n",
        encoding="utf-8")


def package(stage, arch, binary_dir, signing_status):
    stage_payload(stage, arch, binary_dir, signing_status)
    subprocess.run(["wails3", "generate", "webview2bootstrapper", "-dir", str(BUILD / "nsis")],
                   cwd=ROOT, check=True)
    subprocess.run(["makensis", f"-DARG_WAILS_{arch.upper()}_BINARY={stage / 'soha-app.exe'}",
                    f"-DARG_SOHA_PAYLOAD={stage}", f"-DARG_SOHA_BINARY_DIR={binary_dir}", "project.nsi"],
                   cwd=BUILD / "nsis", check=True)


def msi_identity(version, arch):
    match = re.fullmatch(r"(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)(-test\.(0|[1-9][0-9]*))?", version)
    if not match or len(version) > 64:
        raise ValueError("MSI version must be MAJOR.MINOR.PATCH or MAJOR.MINOR.PATCH-test.N")
    number = tuple(int(value) for value in match.group(1, 2, 3))
    if number[0] > 255 or number[1] > 255 or number[2] > 65535:
        raise ValueError("MSI version parts are out of range")
    family = f"https://opensoha.com/soha-app/installer/msi/{arch}/{'test' if match.group(4) else 'stable'}"
    upgrade = uuid.uuid5(uuid.NAMESPACE_URL, family)
    product = uuid.uuid5(upgrade, version)
    return ".".join(map(str, number)), "{" + str(product).upper() + "}", "{" + str(upgrade).upper() + "}"


def package_msi(stage, arch, binary_dir, signing_status, version):
    product_version, product_code, upgrade_code = msi_identity(version, arch)
    if os.name != "nt":
        raise ValueError("WiX MSI binding requires a Windows build runner")
    stage_payload(stage, arch, binary_dir, signing_status)
    output = binary_dir / f"soha-app-{arch}-installer.msi"
    subprocess.run(
        ["wix", "build", "-arch", {"amd64": "x64", "arm64": "arm64"}[arch],
         "-d", f"PayloadDir={stage}", "-d", f"ProductVersion={product_version}",
         "-d", f"ProductCode={product_code}", "-d", f"UpgradeCode={upgrade_code}",
         "-out", str(output), str(BUILD / "msi/Product.wxs")],
        cwd=ROOT, check=True,
    )
    with output.open("rb") as file:
        if file.read(8) != bytes.fromhex("d0cf11e0a1b11ae1"):
            raise ValueError(f"{output.name}: not a Windows Installer database")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("action", choices=("prepare", "verify", "package", "package-msi"))
    parser.add_argument("arch", choices=MACHINES)
    parser.add_argument("--bin-dir", type=Path, default=ROOT / "bin")
    parser.add_argument("--signing-status", choices=("Valid", "NotSigned"))
    parser.add_argument("--version", help="release version for package-msi")
    args = parser.parse_args()
    if args.action == "package-msi" and not args.version:
        parser.error("package-msi requires --version")
    binary_dir = args.bin_dir.resolve()
    stage = binary_dir / f"windows-components-{args.arch}"
    if args.action == "prepare":
        binary_dir.mkdir(parents=True, exist_ok=True)
        if stage.exists():
            verify_components(stage, args.arch)
        else:
            stage.mkdir()
            try:
                prepare(stage, args.arch)
                verify_components(stage, args.arch)
            except BaseException:
                shutil.rmtree(stage)
                raise
    if args.action == "verify":
        verify_components(stage, args.arch)
    if args.action == "package":
        package(stage, args.arch, binary_dir, args.signing_status)
    if args.action == "package-msi":
        package_msi(stage, args.arch, binary_dir, args.signing_status, args.version)


if __name__ == "__main__":
    main()

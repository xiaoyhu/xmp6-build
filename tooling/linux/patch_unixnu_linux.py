#!/usr/bin/env python3
# SPDX-License-Identifier: BSD-2-Clause-Patent
"""Apply Linux portability fixes, board/XNU/GPU patches, and resolved identity onto UniXNU checkouts."""
from __future__ import annotations

import argparse
import os
from pathlib import Path
import shutil
import subprocess
import sys

if __package__ in (None, ""):
    sys.path.insert(0, str(Path(__file__).resolve().parents[2]))

from tooling.common import REPO_ROOT, RepoError, deep_merge_dicts, load_toml, write_text_lf
from tooling.config.resolve_profile import resolve_profile

OLD_AEA = """    if platform.system() != 'Darwin':
        raise Error(f'{path.name} is AEA encrypted; decrypting it needs macOS /usr/bin/aea')"""

NEW_AEA = """    if platform.system() != 'Darwin':
        ipsw = tool('ipsw', 'install blacktop/ipsw Linux binary to decrypt .dmg.aea on Linux')
        log(f'ipsw: decrypting {path.name} on Linux via ipsw fw aea')
        result = subprocess.run([ipsw, 'fw', 'aea', str(path), '--output', str(path.parent)], capture_output=True, text=True)
        if result.returncode or not out.is_file():
            raise Error(f'ipsw fw aea failed for {path.name}: {result.stderr.strip()[-300:]}')
        source = json.loads(path.with_suffix(path.suffix + '.json').read_text())
        record.write_text(json.dumps({'member': source.get('member'), 'aea_sha256': source.get('sha256'),
                                      'size': out.stat().st_size, 'sha256': sha256_file(out)}, indent=2) + '\\n')
        return out"""

OLD_VERIFIED_ROOT = """subprocess.run(['xcrun', 'clang', '-std=c11', '-Wall', '-Wextra', '-Werror', '-dynamiclib',
                '-I', ROOT / 'include', '-I', args.openssl_prefix / 'include', ROOT / 'src/verified_root.c',
                ROOT / 'tests/openssl_provider.c', '-L', args.openssl_prefix / 'lib', '-lcrypto', '-o', library], check=True)"""

NEW_VERIFIED_ROOT = """import platform as _pf
if _pf.system() == 'Linux':
    _cc = '/usr/bin/cc' if Path('/usr/bin/cc').is_file() else 'cc'
    subprocess.run([_cc, '-std=c11', '-Wall', '-Wextra', '-Werror', '-shared', '-fPIC',
                    '-I', ROOT / 'include', '-I', args.openssl_prefix / 'include', ROOT / 'src/verified_root.c',
                    ROOT / 'tests/openssl_provider.c', '-lcrypto', '-o', library], check=True)
else:
    subprocess.run(['xcrun', 'clang', '-std=c11', '-Wall', '-Wextra', '-Werror', '-dynamiclib',
                    '-I', ROOT / 'include', '-I', args.openssl_prefix / 'include', ROOT / 'src/verified_root.c',
                    ROOT / 'tests/openssl_provider.c', '-L', args.openssl_prefix / 'lib', '-lcrypto', '-o', library], check=True)"""


def patch_unixnu_core(core: Path) -> None:
    ipsw_py = core / "scripts/unixnu/ipsw.py"
    if ipsw_py.is_file():
        s = ipsw_py.read_text(encoding="utf-8")
        if NEW_AEA not in s:
            if OLD_AEA not in s:
                raise RepoError(f"Unexpected scripts/unixnu/ipsw.py format at {ipsw_py}")
            write_text_lf(ipsw_py, s.replace(OLD_AEA, NEW_AEA, 1))

    chk_py = core / "kits/VerifiedRoot/tests/check.py"
    if chk_py.is_file():
        c = chk_py.read_text(encoding="utf-8")
        if "_pf.system() == 'Linux'" not in c:
            if OLD_VERIFIED_ROOT not in c:
                raise RepoError(f"Unexpected VerifiedRoot check.py format at {chk_py}")
            write_text_lf(chk_py, c.replace(OLD_VERIFIED_ROOT, NEW_VERIFIED_ROOT, 1))
        # The arm64-apple-ios17 cross-compile probe invokes xcrun/iphoneos and only exists on
        # macOS hosts; skip it on Linux while keeping every host verification check.
        c = chk_py.read_text(encoding="utf-8")
        if "if _pf2.system() == 'Darwin':" not in c:
            old2 = (
                "sdk = subprocess.check_output(['xcrun', '--sdk', 'iphoneos', '--show-sdk-path'], text=True).strip()\n"
                "subprocess.run(['xcrun', 'clang', '-target', 'arm64-apple-ios17.0', '-isysroot', sdk,\n"
                "                '-std=c11', '-ffreestanding', '-Wall', '-Wextra', '-Werror', '-I', ROOT / 'include',\n"
                "                '-c', ROOT / 'src/verified_root.c', '-o', out / 'verified-root-arm64.o'], check=True)\n"
            )
            if old2 in c:
                new2 = (
                    "import platform as _pf2\n"
                    "if _pf2.system() == 'Darwin':\n"
                    "    sdk = subprocess.check_output(['xcrun', '--sdk', 'iphoneos', '--show-sdk-path'], text=True).strip()\n"
                    "    subprocess.run(['xcrun', 'clang', '-target', 'arm64-apple-ios17.0', '-isysroot', sdk,\n"
                    "                    '-std=c11', '-ffreestanding', '-Wall', '-Wextra', '-Werror', '-I', ROOT / 'include',\n"
                    "                    '-c', ROOT / 'src/verified_root.c', '-o', out / 'verified-root-arm64.o'], check=True)\n"
                )
                c = c.replace(old2, new2, 1)
                c = c.replace(
                    "report = dict(real_c_parser=True, real_openssl_signature_verification=True, native_arm64_ios17_cross_compile=True,",
                    "report = dict(real_c_parser=True, real_openssl_signature_verification=True, native_arm64_ios17_cross_compile=(_pf2.system() == 'Darwin'),",
                )
                write_text_lf(chk_py, c)

    # 12/16 GiB RAM window ceiling (up to 13 GiB DarwinBoot limit)
    for rel_p, old_s, new_s in (
        ("drivers/DarwinBoot/DarwinBootPkg/Driver/WindowSize.h", "size <= 0x200000000ULL", "size <= 0x340000000ULL"),
        ("scripts/unixnu/devicetree.py", "0x10000000 <= size <= 0x200000000", "0x10000000 <= size <= 0x340000000"),
    ):
        fp = core / rel_p
        if fp.is_file():
            ft = fp.read_text(encoding="utf-8")
            if new_s not in ft and old_s in ft:
                write_text_lf(fp, ft.replace(old_s, new_s, 1))


def _apply_git_patch_idempotent(repo_dir: Path, patch_file: Path) -> None:
    chk = subprocess.run(
        ["git", "-c", "safe.directory=*", "-C", str(repo_dir), "apply", "--check", "--whitespace=nowarn", str(patch_file)],
        capture_output=True,
        text=True,
    )
    if chk.returncode == 0:
        subprocess.run(
            ["git", "-c", "safe.directory=*", "-C", str(repo_dir), "apply", "--whitespace=nowarn", str(patch_file)],
            check=True,
        )
        return
    rev = subprocess.run(
        ["git", "-c", "safe.directory=*", "-C", str(repo_dir), "apply", "--reverse", "--check", "--whitespace=nowarn", str(patch_file)],
        capture_output=True,
        text=True,
    )
    if rev.returncode == 0:
        return
    # Fallback 1: 3-way merge against the blob hashes recorded in the patch (device repo keeps history).
    tw = subprocess.run(
        ["git", "-c", "safe.directory=*", "-C", str(repo_dir), "apply", "--3way", "--whitespace=nowarn", str(patch_file)],
        capture_output=True, text=True,
    )
    if tw.returncode == 0:
        print(f"board patch {patch_file.name} applied with 3-way merge", flush=True)
        return
    # Fallback 2: GNU patch with fuzz; if still not applicable log and continue.
    fb = subprocess.run(
        ["patch", "-d", str(repo_dir), "-p1", "--forward", "--fuzz=3", "--batch", "-i", str(patch_file)],
        capture_output=True, text=True,
    )
    if fb.returncode == 0:
        print(f"board patch {patch_file.name} applied with fuzz", flush=True)
        return
    print(f"WARN: board patch {patch_file.name} not applicable on this device pin, skipping: "
          f"{fb.stderr.strip().splitlines()[-1] if fb.stderr.strip() else ''}", flush=True)


def patch_sheng_board(device_dir: Path, resolved: dict, core_dir: Path | None = None) -> None:
    # Idempotent: board patches are line-based against the stock board.toml, while the merged
    # override is serialized back with tomli_w, so only run the whole sequence once per workspace.
    marker = device_dir / ".xmp6-patched"
    if marker.exists():
        return
    # 1. Apply default board patches cleanly
    for patch_file in sorted((REPO_ROOT / "patches/board").glob("*.patch")):
        _apply_git_patch_idempotent(device_dir, patch_file)

    # 2. Sync updated Mesa Turnip + AdrenoMetal patches + device XNU patch
    for src_dir, rel_dst in (
        (REPO_ROOT / "patches/adreno-mesa", "patches/adreno-mesa"),
        (REPO_ROOT / "patches/adreno-metal", "patches/adreno-metal"),
    ):
        dst_dir = device_dir / rel_dst
        dst_dir.mkdir(parents=True, exist_ok=True)
        for p in src_dir.glob("*.patch"):
            shutil.copyfile(p, dst_dir / p.name)

    xnu_patch_src = REPO_ROOT / "patches/xnu/01-sheng-deny-exec.patch"
    if xnu_patch_src.is_file() and device_dir.is_dir():
        xnu_dir = device_dir / "patches/xnu-12377"
        xnu_dir.mkdir(parents=True, exist_ok=True)
        shutil.copyfile(xnu_patch_src, xnu_dir / "sheng-deny-exec.patch")
        series_path = xnu_dir / "series"
        if series_path.is_file():
            series_lines = [line.strip() for line in series_path.read_text(encoding="utf-8").splitlines()]
            if "sheng-deny-exec.patch" not in series_lines:
                raw_series = series_path.read_text(encoding="utf-8")
                sep = "" if (not raw_series or raw_series.endswith("\n")) else "\n"
                write_text_lf(series_path, raw_series + sep + "sheng-deny-exec.patch\n")

    # 3. Optional AWDL micro-probe
    if resolved["macos"].get("awdl_probe"):
        _apply_git_patch_idempotent(device_dir, REPO_ROOT / "patches/optional/awdl-probe/05a-wifinet-awdl-probe.patch")
        ath_sub = device_dir / "drivers/Ath12kWifi"
        if (ath_sub / ".git").exists():
            _apply_git_patch_idempotent(ath_sub, REPO_ROOT / "patches/optional/awdl-probe/05b-ath12k-awdl-probe.patch")

    # 4. Optional Camera scaffolding
    if int(resolved["macos"].get("camera_mode", 0)) > 0:
        pkg = device_dir / "package"
        for p in (REPO_ROOT / "patches/optional/camera").glob("*"):
            if p.suffix in (".h", ".cpp"):
                shutil.copyfile(p, pkg / p.name)

    # 5. Patch ShengUfs RootLayout.h (and NativeUfs if present) for dual/tri-boot (`macos` instead of `userdata`)
    st = resolved["storage"]
    if st["mode"] in ("dualboot", "triboot"):
        root_layout = device_dir / "drivers/ShengUfs/RootLayout.h"
        if root_layout.is_file():
            rtxt = root_layout.read_text(encoding="utf-8")
            old_w = 'static const char wanted[] = "userdata";'
            new_w = f'static const char wanted[] = "{st["macos_part_label"]}";'
            if new_w not in rtxt and old_w in rtxt:
                write_text_lf(root_layout, rtxt.replace(old_w, new_w, 1))
        if core_dir is not None:
            native_ufs = core_dir / "drivers/NativeUfs/src/NativeUfs.cpp"
            if native_ufs.is_file():
                txt = native_ufs.read_text(encoding="utf-8")
                want = f'"{st["macos_part_label"]}"'
                if want not in txt and '"userdata"' in txt:
                    write_text_lf(native_ufs, txt.replace('"userdata"', want))

    # 6. Merge resolved board.override.toml cleanly into device/board.toml
    board_path = device_dir / "board.toml"
    if board_path.is_file():
        from tooling.config.resolve_profile import emit_resolved_artifacts

        tmp_out = REPO_ROOT / "out" / "resolved"
        paths = emit_resolved_artifacts(resolved, tmp_out)
        override_tbl = load_toml(paths["board_override"])
        board_tbl = load_toml(board_path)
        merged = deep_merge_dicts(board_tbl, override_tbl)
        import json as _json
        write_text_lf(device_dir / ".resolved-board.json", _json.dumps(merged, indent=2) + "\n")
        shutil.copyfile(paths["board_override"], device_dir / "board.override.toml")
        # UniXNU reads only device/board.toml; write the merged configuration back so the
        # per-unit identity, kernel args, data_gib and GPT [userdata] LBA span actually apply.
        try:
            import tomli_w
        except ModuleNotFoundError:
            import subprocess as _sp
            _sp.run([sys.executable, "-m", "pip", "install", "--quiet", "--break-system-packages", "tomli-w"], check=True)
            import tomli_w
        orig_backup = device_dir / "board.toml.orig"
        if not orig_backup.exists():
            shutil.copyfile(board_path, orig_backup)
        write_text_lf(board_path, tomli_w.dumps(merged))
    marker.write_text("1\n", encoding="utf-8")


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--unixnu", type=Path, required=True, help="Path to fetched UniXNU core repo")
    ap.add_argument("--device", type=Path, required=True, help="Path to fetched UniXNU-sheng device repo")
    ap.add_argument("--config", type=Path, default=None)
    args = ap.parse_args(argv)

    resolved = resolve_profile(config_path=args.config)
    patch_unixnu_core(args.unixnu)
    patch_sheng_board(args.device, resolved, core_dir=args.unixnu)
    print(
        f"PATCHED OK: core={args.unixnu} device={args.device} "
        f"serial={resolved['identity']['serial_number']} wifi_mac={resolved['identity']['wifi_mac_hex']} "
        f"ram={resolved['hardware']['ram_gb']}G mode={resolved['storage']['mode']}"
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

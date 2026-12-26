#!/usr/bin/env python3
"""Write a compilation database for the module's kernel sources from kbuild's own records.

kbuild saves the exact flags it compiled with in a hidden .<object>.o.cmd file next to every
object. Those are the flags that matter -- they carry every -I of the tree the module was built
against, plus the target and the language settings -- so a tool reading this database analyses
the module the way it was really compiled, instead of with guessed include paths.

Usage: kbuild-compile-commands.py <kmi> [output] [--stage-dir DIR]
"""
import argparse
import glob
import json
import os
import pathlib
import re
import sys

EXCLUDED_SOURCES = {"asm_offsets.c", "viola_libecc.c"}
REPO_ROOT = pathlib.Path(__file__).resolve().parent.parent


def discover_sources() -> set[str]:
    src_dir = REPO_ROOT / "src"
    return {
        p.name
        for p in src_dir.glob("*.c")
        if p.name not in EXCLUDED_SOURCES and not p.name.endswith(".mod.c")
    }


def commands(stage_dir: str, sources: set[str]):
    """Yield one (source path, command line) per kernel source of one KMI."""
    for saved in sorted(glob.glob(os.path.join(stage_dir, ".*.o.cmd"))):
        text = pathlib.Path(saved).read_text(errors="replace").replace("\\\n", " ")
        match = re.search(r"^(?:saved)?cmd_\S+ := (.*)$", text, re.M)
        if not match:
            continue
        line = match.group(1)
        source = re.search(r"(\S+\.c)\s*$", line)
        if not source:
            continue
        name = os.path.basename(source.group(1))
        if name not in sources:
            continue
        # The tree's own clang takes a flag this clang-tidy does not know; it only asks the
        # compiler to zero auto variables, which is not what is being analysed here.
        line = line.replace(
            " -enable-trivial-auto-var-init-zero-knowing-it-will-be-removed-from-clang",
            "",
        )
        path = str((REPO_ROOT / "src" / name).resolve())
        yield path, line.replace(source.group(1), path)


def main(argv: list[str]) -> int:
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("kmi")
    ap.add_argument(
        "output",
        nargs="?",
        default=None,
    )
    ap.add_argument("--stage-dir", default=None)
    args = ap.parse_args(argv[1:])

    stage_dir = args.stage_dir or str(REPO_ROOT / "build/kmi" / args.kmi)
    ddk_root = os.environ.get("DDK_ROOT", "/opt/ddk")
    base_kmi = re.sub(r"-kg[0-9]+$", "", args.kmi)
    direct_kdir = os.path.join(ddk_root, "kdir", args.kmi)
    env_kdir = os.environ.get("KDIR")
    if os.path.isdir(direct_kdir):
        directory = os.path.abspath(direct_kdir)
    elif (
        env_kdir
        and os.path.isdir(env_kdir)
        and os.path.basename(os.path.normpath(env_kdir)) in (args.kmi, base_kmi)
    ):
        directory = os.path.abspath(env_kdir)
    else:
        directory = os.path.abspath(os.path.join(ddk_root, "kdir", base_kmi))
    sources = discover_sources()
    database = [
        {"directory": directory, "command": line, "file": path}
        for path, line in commands(stage_dir, sources)
    ]
    out_path = (
        pathlib.Path(args.output)
        if args.output
        else (REPO_ROOT / "build/tidy/kernel/compile_commands.json")
    )
    out_path.parent.mkdir(parents=True, exist_ok=True)
    out_path.write_text(json.dumps(database, indent=1) + "\n", encoding="utf-8")
    print(f"{len(database)} translation unit(s) for {args.kmi}")
    return 0 if database else 1


if __name__ == "__main__":
    sys.exit(main(sys.argv))

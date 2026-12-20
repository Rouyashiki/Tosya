#!/usr/bin/env python3
"""Exercise the production soft-reboot callback against real flock owners."""
import os
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
import time

WORKER = r'''
import fcntl, os, pathlib, signal, struct, sys, time
root, mode = pathlib.Path(sys.argv[1]), sys.argv[2]
lock = (root / "state/sync.lock").open("w+")
fcntl.flock(lock, fcntl.LOCK_EX)
boot = pathlib.Path("/proc/sys/kernel/random/boot_id").read_text().strip()
ticks = pathlib.Path("/proc/self/stat").read_text().rsplit(")", 1)[1].split()[19]
if mode == "old-boot": boot = "00000000-0000-0000-0000-000000000000"
if mode == "old-process": ticks = str(int(ticks) + 1)
lock.write(f"{os.getpid()} 0 apks-v1\nresult-v2 - pending\n")
if mode != "missing": lock.write(f"daemon-v1 {boot} {ticks}\n")
lock.flush()
def terminate(*args):
    (root / "signaled").touch()
    lock.seek(0)
    lock.write("apks-v1\n")
    lock.truncate()
    lock.flush()
    sys.exit(0)
signal.signal(signal.SIGTERM, terminate)
(root / "ready").touch()
while True: signal.pause()
'''


def main():
    source = Path(__file__).resolve().parents[1] / "module/emulated-soft-reboot.sh"
    failed = False
    for mode in ("old-boot", "old-process", "missing", "valid"):
        with tempfile.TemporaryDirectory(prefix="tosya-soft-reboot-") as tmp:
            root = Path(tmp)
            (root / "state").mkdir()
            (root / "bin").mkdir()
            (root / "bin/tosya-sync").symlink_to(os.path.realpath(sys.executable))
            (root / "state/boot-id").write_text("test\n")
            shutil.copyfile(source, root / source.name)
            child = subprocess.Popen([sys.executable, "-c", WORKER, str(root), mode])
            try:
                deadline = time.monotonic() + 5
                while not (root / "ready").exists():
                    if child.poll() is not None or time.monotonic() >= deadline:
                        raise RuntimeError("lock owner did not become ready")
                    time.sleep(0.01)
                result = subprocess.run(["sh", str(root / source.name)], timeout=5)
                signaled = (root / "signaled").exists()
                if mode == "valid":
                    ok = result.returncode == 0 and signaled and (
                        root / "state/previous-sync").read_text().strip() == "soft-reboot"
                else:
                    ok = result.returncode != 0 and not signaled and child.poll() is None
                print(f"{'PASS' if ok else 'FAIL'} soft reboot identity {mode}", flush=True)
                failed |= not ok
            finally:
                if child.poll() is None:
                    child.kill()
                child.wait()
    return int(failed)


if __name__ == "__main__":
    sys.exit(main())

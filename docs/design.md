# Design

## Layout

One file per mechanism, so that what can be swapped is a swap of a file and not of an `if`:

```
callsite.c        unified ARM64 callsite BL hook engine: single-pass .text scan,
                  shared RO/X near-island veneers, and batch stop_machine publication
probe.c           bounded caller inspection with distinct absent/unreadable results
inline_alloc.c    private near-island page allocation and RW/NX to RO/X sealing
a64_scan.c        abstract interpreter for recovering struct nameidata offsets from lookup_fast
hooks.c           callsite BL handlers and install/fallback orchestration
hooks_asm.S       zero-stack, zero-PAC ARM64 fast-path stubs with asm-offsets
patch.c           kallsyms resolution, safe reads, instruction batches, and core-data pointer writes
inode_hook.c      per-file file_operations shadow open for naming isolated children
inode_index.c     RCU-published two-bucket cuckoo index for tracked (dev, ino) pairs
dir_mask.c        name hashing, synthetic mask generation, and generational mask pool
dir_index.c       per-parent single-cacheline 3-way bucket index
dir_guard.c       VFS i_op guards, lookup masking, write/rename guards, and publication
dir_hook.c        parent directory registration, per-boot 128-bit random seed, and cgroup uid_<n>
dir_compat.c      VFS comparison/reclaim callbacks and permission-reader synchronization
policy.c          hot-path UID hiding query and RCU snapshot lifecycle
policy_build.c    caller rule-group folding and target-line layout builder
tag.c status.c    per-task birth identity tags and module status reporting
netlink.c         privileged Generic Netlink v10 BEGIN/BATCH/END control plane
```

## Unified callsite BL hook

The direct backend rewrites `BL` instructions in core kernel text (`[_stext, _etext)`)
that target the hooked symbol. Caller inspection selects reachable targets before installation;
VFS callbacks and the eviction tracepoint provide the fallback paths described below.

| target | role |
| --- | --- |
| `find_user` | UID existence queries (`getpriority`, `setpriority`, `ioprio_get`, `ioprio_set`) |
| `commit_creds` | identity birth tracking when credential setters commit new credentials |
| `lookup_fast` / `__d_lookup_rcu` | fast dcache walk masking for hidden package data directories |
| `d_lookup` / `__d_lookup` | dcache lookup masking on create/unlink/mkdir/O_CREAT paths |
| `d_alloc_parallel` | in-lookup dentry masking on cold miss paths |
| `security_inode_rename` | cross-directory rename write guard for protected parents |
| `unlock_new_inode` | shadow newly instantiated APK/lib inodes and rebind dormant directory guards |
| `evict` | reclaim shadow and directory guard records on inode eviction |
| `d_splice_alias` | rebind dormant directory guards before alias publication in the VFS fallback |

The original function bodies are never modified or relocated: no displaced-prefix trampoline,
no PAC/BTI prologue re-signing, no syscall table patching, and no LSM hook list patching.
Each handler calls the native function directly through a `__nocfi` wrapper using its resolved
raw symbol address.

If any call site cannot reach its handler within ARM64's +/-128 MiB `BL` range, a single shared
near-island page (allocated RW/NX outside the kernel image and sealed RO/X before publication)
holds 16-byte `LDR x16, #8; BR x16; .quad target` veneers. `BR x16` preserves `LR`, `SP`,
arguments, `NZCV`, and Shadow Call Stack (`x18`), and lands on `BTI c` / `PAC*SP`. All
rewritten `BL` instructions are verified and published atomically in a single `stop_machine()`
pass via `aarch64_insn_patch_text_nosync()`, with a permanent module reference held prior to
publication.

## VFS fallback selection and lifetime

Fallback selection uses the running kernel's symbols and verified call paths across supported
KMIs. It does not depend on a device name or kernel release. Symbol ranges come from kallsyms
size/offset lookup, with symbol walking as a fallback. Bounded caller probes distinguish a
confirmed call, a completed negative scan, and an inspection error. Read failures and truncated
negative scans propagate errors. Caller-restricted installation checks every available caller
and cold section before publishing the batch.

| Capability | Selection |
| --- | --- |
| Fast walk | Use verified `lookup_fast` calls with a recovered `nameidata` layout, or verified `__d_lookup_rcu` calls. |
| REF lookup | Select `d_lookup` or `__d_lookup` from their reachable caller paths. |
| General inode reclaim | Use `evict` only when reachable from `iput` / `iput_final`; otherwise try `android_vh_evict`. |
| Directory VFS fallback | When direct fast-walk coverage is unavailable, verify all supplemental REF/alias paths and required installed hooks before enabling `DIR_COMPAT`. |

The directory fallback is automatic by default; `dir_compat=0` disables it for diagnosis.
Its current prerequisites include separate `__d_lookup` calls in `walk_component`,
`path_lookupat` and `path_openat`, plus `f2fs_lookup` calling `d_splice_alias`. The latter
covers alias publication when inode initialization inlines `unlock_new_inode`. Required UID,
lookup, allocation, rename and inode-initialization hooks must also install successfully.

For ruled lookups, the guarded `i_op->permission` callback converts an RCU walk to a REF walk
with `-ECHILD`. Native permission checks remain in force. A parent `d_compare` callback rejects
ruled positive cache matches, including inlined REF lookups, while preserving native comparison
and other dentry operations. New aliases receive the same coverage before their REF walk proceeds.

Directory retirement uses `s_op->evict_inode` and `s_op->put_super`. Each published callback
retains an immutable native-operation snapshot, and the original `s_op` address is preserved
for filesystems that compare table identity. A temporary RW/NX alias permits aligned pointer
compare/exchange only within core kernel data. A partial write leaves valid, permanently owned
callbacks and does not publish a guard. Fixed callback slots bound storage without retaining
inode, dentry or superblock references. Unmount retires dormant guards before superblock reuse.

First registration prepares reclaim and alias coverage before publishing the guard. Refresh
reuses a live guard's installed reclaim chain and checks its current alias; it does not rerun
first-install validation on a later owner's replacement operation table. Publishing an inode
permission wrapper drains old readers before clearing `IOP_FASTPERM` when required.

`DIR_COMPAT` reports directory coverage separately from `LOOKUP_FAST` and `EVICT`. In particular,
directory reclaim callbacks do not supply general APK shadow retirement, so a missing `EVICT`
capability remains visible in status. The extra comparisons and RCU-to-REF transitions can
change lookup cost; direct hooks remain preferred when their paths are available.

## Queries

The USER lookups answer as if the uid did not exist:

```
getpriority(PRIO_USER, uid)       -> -ESRCH
ioprio_get(IOPRIO_WHO_USER, uid)  -> -ESRCH
setpriority / ioprio_set         -> -ESRCH when the request reaches USER lookup
```

The USER branches of `getpriority`, `setpriority`, `ioprio_get`, and `ioprio_set` use `find_user()`
to look up an existing `user_struct`. The fast-path stub in `hooks_asm.S` bypasses RCU for
unruled callers, targets below `10000`, and root (`fsuid == 0`). For ruled callers (and pending
isolated children when wildcard rules are active), `tosya_find_user_ruled()` queries the
RCU-published policy snapshot and selects either the original UID or `uid | POLICY_UID_MASK_BIT`
(bit 30) via `csel`. Because bit 30 lies above `2 * UIDHASH_BITS` for every Linux UID hash table,
the masked UID hashes into the target's own bucket without needing a replacement pool or runtime
hash probing, while never matching a real UID or `INVALID_UID`. If the native lookup still returns
an object when masked, the hook releases it via `free_uid()` and returns `NULL`.

Callers with identical hidden target sets are folded into shared group IDs (`cid[app]`). When at
most 64 distinct rule groups exist, each target slot uses `struct uid_pair64` with an inline
64-bit group mask; otherwise caller masks are interned in `mask_pool`.

## Hiding a package's data directories

A hidden package's name is a directory under `/data/user/<u>/<pkg>`, `/data/data/<pkg>` (sharing
an inode with `/data/user/0/<pkg>`), `/data/user_de/<u>/<pkg>`, and cgroup UID directories under
`/sys/fs/cgroup/apps/uid_<n>` and `/sys/fs/cgroup/system/uid_<n>` (derived automatically from the
active UID policy pairs). Protected parent inodes are resolved at load, on `KAUX_CMD_REFRESH`, and
at the end of every names stream. Each protected parent receives an embedded per-parent copy of
`inode_operations` inside `g_dir_pool` (offset 0) so hot-path checks identify protected parents
with a single address-range test, with no long-term `igrab()`/`dget()` pin and automatic
dormant/rebind handling across `evict` and `unlock_new_inode`.

At module initialization (`tosya_dir_init()`), the kernel generates a per-boot 128-bit random seed
via `get_random_bytes()` to derive synthetic mask names (`~...` / `uid_~...`, syntactically
disjoint from valid Android package names and cgroup `uid_<digits>`) and 64-bit fingerprints for
each parent's single-cacheline 3-way bucket index (`dir_index.c`). When a ruled caller walks a
hidden name, the lookup hook substitutes the precomputed mask and VFS hash before dcache
consultation so hidden and absent names take the same negative-dentry path.

## Naming an isolated child

An isolated process gets its uid at birth and nothing else says which app it came from:

1. **Birth.** The caller-scoped `commit_creds` callsite hook inside `__sys_setuid`,
   `__sys_setreuid`, `__sys_setresuid`, and `__sys_setfsuid` stores a one-based app tag in bits
   40..53 of `thread_info.flags`. Both `tosya_tag_adopt()` and `tosya_tag_prime()` encode the tag
   as `(uid % 100000) % TOSYA_APP_SPAN + 1`, where `TOSYA_APP_SPAN` is 10000. UID 10000 gets
   tag 1. Zero means untagged. Isolated children (`uid % 100000 >= 90000`) get pending bit 55
   across the thread group. Non-root birth tags are immutable. When root (`old_uid == 0`)
   transitions to an app UID, it replaces inherited tags.
2. **First shadowed APK open.** Tracked `(dev, ino)` APK/library records live in an RCU-published
   two-bucket cuckoo index (`inode_index.c`) and replace `inode->i_fop` with a per-record copy
   whose `->open` (`tosya_shadow_open`) names the pending thread group from `s->app` on first open.
   Reclaimed inodes are marked lock-free in `evict` and freed via RCU on the next APK stream `END`.
3. **Already-running tasks.** `tosya_tag_prime()` derives tags for tasks running before module
   load.

## Policy, APK, and directory synchronization

`tosya-sync` (built under `src/tools/tosya-sync/`) watches HMA and HMA-OSS configuration files,
preset caches, `/data/system/packages.xml` (ABX binary and text XML), `/data/system/users`, and
`/data/app`, then pushes the resolved UID pairs, hidden package names, and tracked APK `(dev, ino)`
records to `tosya.ko` over Generic Netlink v10.

A readable, empty policy clears the active policy. If the kernel rejects a `POLICY` or `NAMES`
stream before publication, the previous snapshot stays active. An error from `END` can also
occur after publication. A directory index rebuild can fail after the new policy takes effect,
and a `NAMES` stream can publish the accepted names and return `-EIO` for rejected records.

APK messages are incremental `ADD`/`DEL` deltas reconciled by `(dev, ino)` with
per-batch status confirmation and single-record retry on partial failure.
After a `DEL`, a cached inode can still point to a parked file operations table. When the
same inode is added again, the kernel recovers its original operations from that table
so that opening the file cannot call the wrapper recursively.

During a KernelSU userspace update, both installations share the same `state/sync.lock` inode.
The daemon advertises `apks-v1` after its PID and manual sync sequence. With a pending
`previous-sync` marker, the retiring daemon replaces that line under the exclusive lock with
an `apks-v1` line, a 32-bit record count and the corresponding `kaux_apk_rec` entries.

If the lock is busy, `--once` forwards its request to the running daemon or fails.
When it acquires the lock during a handoff, it reads the saved records and invalidates
the first byte of the header before syncing. The writer restores that byte only after
writing all records and setting the file length. A process interruption or a short write
leaves the snapshot unreadable, so activation waits for a reboot.

The new daemon reconciles removed APKs and changed UIDs and retries pending deletions.
If an unchanged APK's `ADD` lost its confirmation, the daemon retries the `ADD` directly.

The installer appends `idle` to `previous-sync` only when it can lock an empty `sync.lock`.
If the callback finds a daemon that started later, it clears `idle` before requesting
shutdown. After acquiring the exclusive lock, the replacement checks the marker and
verifies that `/proc/self/exe` and the installed `bin/tosya-sync` refer to the same file.
An Action process still running the old executable exits without consuming the handoff.

A standalone `--once` run before the update can leave an empty lock while the kernel
still holds APK records. An empty lock requires `idle`, a zero APK count and a clear
`KAUX_F_APKS_PENDING` flag. A missing confirmation or a leftover PID requires a reboot.
If the marker appears during `--once`, that process can transfer its records only if
the initial kernel status confirmed an empty table with no pending updates. A later
count cannot tell it which records existed before the sync.

Boot discards the previous kernel's records. If the old daemon lacks transfer support, its
identity cannot be verified or the lock stays busy for 30 probes, activation requires a reboot.
If a standalone sync takes the lock after the shell probe, the replacement daemon waits up to
30 seconds. A timeout or watcher startup failure leaves the handoff available for retry.
Once its watcher opens, the daemon writes the PID and sequence number, sets the file
length, then publishes the first byte. Only the daemon clears the marker after all
three steps succeed. A failed PID write stops activation and leaves the marker in place.

## Patch writes

`patch.c` uses the running kernel's `aarch64_insn_patch_text_nosync` helper inside `stop_machine()`
for atomic batch publication (`tosya_patch_insns`). Every expected instruction word is verified
before any site is modified; cache maintenance finishes while CPUs are stopped, and every
participating CPU executes `ISB` before resuming. The module holds a permanent reference before
publishing callsite hooks, so an active module stays loaded until reboot.

## Diagnostics

Diagnostics sit behind a static key (jump label): with the key off the branch is a NOP.

```sh
/data/adb/ksud insmod /data/local/tmp/tosya.ko debug=1
```

Runtime state is queried via `KAUX_CMD_STATUS` (`tosya-sync status`), which reports hook and
subsystem flags (`KAUX_F_*`), active APK shadow counts and failures, hidden directory name/guard
counts, update counters, and `last_error`.

## Trust

- The Generic Netlink family `tosya` sets `GENL_ADMIN_PERM` on every command. For `BATCH`, the
  handler checks the sender before enforcing the 4-byte `COUNT` and 32 KiB `RECORDS` limit.
  If either length is invalid, the owner's stream closes and `END` cannot publish a partial set.
- Nothing the kernel reads comes from an app-writable path; the per-boot 128-bit mask/fingerprint
  key stays internal to kernel memory and is never exported over Netlink.
- The identity tag uses bits 40..53 and pending bit 55 of `thread_info.flags`, updated with
  `cmpxchg` to preserve concurrent kernel `TIF_*` mutations.
- Timing indistinguishability is not guaranteed on all hardware; verify with `uidbench` on the
  target kernel.

## Protocol

Little-endian Generic Netlink v10, defined once in `src/include/kaux.h` and shared by `tosya.ko`
and `tosya-sync`. Family name is `tosya`, family version is `10` (mismatched versions receive
`-EPROTONOSUPPORT`), and `struct kaux_status` carries `magic`, `size` (60 bytes), and `version`.

```
KAUX_CMD_PING     (1)  no attributes -> ACK
KAUX_CMD_BEGIN    (2)  KAUX_ATTR_KIND (u32: POLICY=0, APKS=1, NAMES=2)
KAUX_CMD_BATCH    (3)  KAUX_ATTR_COUNT (u32) + KAUX_ATTR_RECORDS (binary, <= 32 KiB)
KAUX_CMD_END      (4)  optional KAUX_ATTR_FLAGS (u32: KAUX_END_F_DEFER_DIR=0x1)
KAUX_CMD_STATUS   (5)  reply: KAUX_ATTR_STATUS = struct kaux_status (60 bytes)
KAUX_CMD_REFRESH  (6)  no attributes: re-scan protected parent directories
```

Record layouts inside `KAUX_ATTR_RECORDS`:

- `KAUX_KIND_POLICY (0)`: `count` x `struct kaux_policy_rec` (8 bytes: `caller, target`).
- `KAUX_KIND_APKS (1)`: `count` x `struct kaux_apk_rec` (24 bytes, 8-byte aligned: `ino, op, uid, dev, pad`).
- `KAUX_KIND_NAMES (2)`: `count` x (`struct kaux_name_rec` (8 bytes: `caller, name_len`) + `name_len` bytes zero-padded to 4 bytes).

`POLICY` and `NAMES` streams are staged and atomically swapped at `END` (`KAUX_END_F_DEFER_DIR`
lets a `POLICY` stream skip an intermediate directory index rebuild when a `NAMES` stream
immediately follows). `APKS` records apply incrementally per batch and rebuild the cuckoo index
at `END`. The kernel sets `KAUX_F_APKS_PENDING` before applying the first record of a batch.
After an abort or timeout, the reported APK count can be stale. Only an APK `END` that
recounts the table clears this flag.

| limit | value |
| --- | --- |
| `(caller, target)` pairs (`POLICY_MAX_PAIRS`) | 65536 |
| caller rule groups (`POLICY_MAX_CALLERS`) | 4096 |
| apk/lib records (`TOSYA_APK_MAX`) | 65536 |
| protected parent dirs (`TOSYA_DIR_MAX`) | 1024 |
| hidden names per set (`TOSYA_HIDDEN_MAX`) | 8192 |
| netlink batch payload (`KAUX_BATCH_BYTES`) | 32 KiB |

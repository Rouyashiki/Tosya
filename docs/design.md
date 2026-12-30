# Design

## Layout

One file per mechanism, so that what can be swapped is a swap of a file and not of an `if`:

```
auth.c            Viola kernel-side loader admission, OpenPGP P-521 manifest verifier,
                  canonical PID-1 path/module.prop verification, and Netlink caller admission
callsite.c        unified ARM64 callsite BL hook engine: single-pass .text scan,
                  shared RO/X near-island veneers, and batch stop_machine publication
probe.c           bounded caller inspection with distinct absent/unreadable results
inline_alloc.c    private near-island page allocation and RW/NX to RO/X sealing
a64_scan.c        abstract interpreter for recovering struct nameidata offsets from lookup_fast
hooks.c           callsite BL handlers and install/fallback orchestration
hooks_asm.S       zero-stack, zero-PAC ARM64 fast-path stubs with asm-offsets
patch.c           kallsyms resolution, safe reads, and atomic instruction batches
conflict.c        mutual-exclusion guard against conflicting modules (fgetpriority) and IKCONFIG
inode_hook.c      per-file file_operations shadow open for naming isolated children
inode_index.c     RCU-published two-bucket cuckoo index for tracked (dev, ino) pairs
dir_mask.c        name hashing, synthetic mask generation, and generational mask pool
dir_index.c       per-parent single-cacheline 3-way bucket index
dir_guard.c       VFS i_op/i_fop guards, lookup masking, stat alignment, readdir filtering,
                  write/rename guards, and publication
dir_hook.c        parent directory registration, user/profile/storage scanning, per-boot 128-bit
                  random seed, and cgroup uid_<n>
dir_compat.c      VFS comparison/reclaim callbacks and permission-reader synchronization
policy.c          hot-path UID hiding query and RCU snapshot lifecycle
policy_build.c    caller rule-group folding and target-line layout builder
tag.c status.c    per-task birth identity tags and module status reporting
netlink.c         privileged Generic Netlink v12 BEGIN/BATCH/END control plane
```

## Unified callsite BL hook

The direct backend rewrites `BL` instructions in host EL1 core kernel text (`[_stext, _etext)`
excluding page-aligned EL2 `HYPERVISOR_TEXT` — `__hyp_idmap_text` and `__hyp_text` — and
non-`swapper_pg_dir` transition sections such as `IDMAP_TEXT`, `TRAMP_TEXT`, `HIBERNATE_TEXT`,
and `KEXEC_TEXT`) that target the hooked symbol, keeping strict fail-closed read checks across
every remaining host text span. Caller inspection selects reachable targets before installation;
VFS callbacks and the eviction tracepoint provide the fallback paths described below.

| target | role |
| --- | --- |
| `find_user` | UID existence queries (`getpriority`, `setpriority`, `ioprio_get`, `ioprio_set`) |
| `commit_creds` | identity birth tracking when credential setters commit new credentials |
| `lookup_fast` / `__d_lookup_rcu` | fast dcache walk masking for hidden package data directories |
| `d_lookup` / `__d_lookup` | dcache lookup masking on create/unlink/mkdir/O_CREAT and split REF-walk paths |
| `d_alloc_parallel` | in-lookup dentry masking on cold miss paths |
| `security_inode_rename` / `vfs_rename` | cross-directory rename write guard for protected parents |
| `unlock_new_inode` | shadow newly instantiated APK/lib inodes and rebind dormant directory guards |
| `evict` / `inode_wait_for_writeback` | reclaim shadow and directory guard records on inode eviction before unhash |
| `generic_shutdown_super` | retire dormant directory and stat guards on superblock unmount (falls back to `android_vh_put_super`) |
| `d_splice_alias` | rebind dormant directory guards, refresh dentry-only resplices, and restore live FUSE-BPF guards before alias publication (falls back to `d_splice_alias_ops` on `>= 6.18`) |
| `iterate_dir` | filter `getdents`/`readdir` directory streams (including pre-opened `fd`s) without mutating `inode->i_fop` (falls back to VFS `i_fop` when partially inlined) |
| `filename_create` | block `mkdir` / `mknod` / `symlink` / `link` against hidden or mask names when an external wrapper owns `inode->i_op` |
| `security_inode_create` | block `open(..., O_CREAT)` against hidden or mask names when an external wrapper owns `inode->i_op` (falls back to `may_o_create` or open-create `inode_permission`) |

The original function bodies are never modified or relocated: no displaced-prefix trampoline,
no PAC/BTI prologue re-signing, no syscall table patching, and no LSM hook list patching.
Each handler calls the native function directly through a `__nocfi` wrapper using its resolved
raw symbol address. On non-kCFI kernels (`< 6.1`), verified `<sym>.cfi_jt` jump-table stubs
that branch directly to the raw entry are matched as equivalent `BL` targets without modifying
the jump-table entries themselves.

If any call site cannot reach its handler within ARM64's +/-128 MiB `BL` range, a single shared
near-island page (allocated RW/NX outside the kernel image and sealed RO/X before publication)
holds 16-byte `LDR x16, #8; BR x16; .quad target` veneers. `BR x16` preserves `LR`, `SP`,
arguments, `NZCV`, and Shadow Call Stack (`x18`), and lands on `BTI c` / `PAC*SP`. All
rewritten `BL` instructions are verified and published atomically in a single `stop_machine()`
pass via `aarch64_insn_patch_text_nosync()`, with a permanent module reference held prior to
publication.

## Conflict protection

Before registering the module notifier, allocating policy tables, or patching any call site,
`conflict.c` refuses kernels exposing conflicting symbols (`gphook_find_user`) or
`CONFIG_FGETPRIORITY=y` in inflated `kernel_config_data` (IKCONFIG); unreadable IKCONFIG logs a
warning and continues. It then acquires `module_mutex`, scans the kernel's `modules` list
(including `UNFORMED` and `GOING` entries) for conflicting modules (`fgetpriority`), and arms an
`INT_MAX`-priority module notifier before releasing the lock; missing `module_mutex` or `modules`
fails closed with `-EOPNOTSUPP`. Once active, `MODULE_STATE_COMING` loads of conflicting modules
are rejected with `-EBUSY` before their init routines run, setting `KAUX_F_CONFLICT_BLOCKED` in
status until module unload.

## VFS fallback selection and lifetime

Fallback selection uses the running kernel's symbols and verified call paths across supported
KMIs. It does not depend on a device name or kernel release. Symbol ranges come from kallsyms
size/offset lookup, with symbol walking (including `.llvm.<dec>` and `$<32-hex>` promoted LTO
aliases) as a fallback. Bounded caller probes distinguish a
confirmed call, a completed negative scan, and an inspection error. Read failures and truncated
negative scans propagate errors. Caller-restricted installation checks every available caller
and cold section before publishing the batch.

| Capability | Selection |
| --- | --- |
| Fast walk | Use verified `lookup_fast` calls with a recovered `nameidata` layout, or verified `__d_lookup_rcu` calls. |
| REF lookup | Select `d_lookup`, `__d_lookup`, or non-nesting split `d_lookup` + `__d_lookup` from their reachable caller paths. |
| Cross-directory rename | Use `security_inode_rename` when reachable from `vfs_rename` / `do_renameat2`; otherwise fall back to verified `vfs_rename` calls. |
| General inode reclaim | Use `evict` when reachable across all active eviction roots (`iput` and batch reclaimers); otherwise try `android_vh_evict`, then verified pre-unhash `inode_wait_for_writeback` (`I_FREEING`-gated). |
| Directory VFS fallback | When direct fast-walk coverage is unavailable, verify all supplemental REF/alias paths and required installed hooks before enabling `DIR_COMPAT`. |

The directory fallback is automatic by default; `dir_compat=0` disables it for diagnosis,
`fast_walk=0` forces it for testing, and `pure_vfs=1` additionally suppresses dcache-walk and
`iterate_dir` callsite hooks to exercise pure VFS callback coverage. Its prerequisites verify
that present `f2fs_lookup` / `ext4_lookup` / `fuse_lookup` / `kernfs_iop_lookup` symbols reach
`d_splice_alias` (or `d_splice_alias_ops`), and that required UID, rename (`security_inode_rename`
or `vfs_rename`), and splice-alias hooks install successfully. When `d_lookup` / `__d_lookup` /
`d_alloc_parallel` remain patchable and all three `fs/namei.c` REF-walk roots (`link_path_walk`,
`path_lookupat`, and `path_openat`) reach `__d_lookup`, REF-walk dcache masking is installed as
an accelerator; when those helpers are inlined, `i_op->permission` (`-ECHILD`), parent
`d_op->d_compare`, `i_op->lookup` / `atomic_open`, and `i_fop` provide complete VFS coverage.
`filename_create` and `security_inode_create` (falling back to `may_o_create` or open-create
`inode_permission`) enforce `open(O_CREAT)` / `mkdir` / `mknod` / `symlink` / `link` write
blocking when an outer VFS owner wraps `inode->i_op`.

For ruled lookups, the guarded `i_op->permission` callback converts an RCU walk to a REF walk
with `-ECHILD`. Native permission checks remain in force. A parent `d_compare` callback rejects
ruled positive cache matches, including inlined REF lookups, while preserving native comparison
and other dentry operations. New aliases receive the same coverage before their REF walk proceeds.

Directory retirement prefers global eviction (`evict`, `android_vh_evict`, or
`inode_wait_for_writeback`) paired with
`generic_shutdown_super` (or `android_vh_put_super`) so no `super_operations` table is
modified. When global callbacks are incomplete, non-`kernfs` superblocks atomically swap `sb->s_op`
on the writable `super_block` to an immutable native-operation snapshot in fixed callback slots
without touching `.rodata`, while `kernfs` retains `sb->s_op == &kernfs_sops` and uses verified
`kernfs_evict_inode -> clear_inode` and unmount hooks (or skips registration fail-closed). Fixed
callback slots bound storage without retaining inode, dentry or superblock references. Unmount
retires dormant guards before superblock reuse.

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
unruled callers and root (`fsuid == 0`), while routing every target UID of a ruled caller
uniformly into `tosya_find_user_ruled()` so `uid < 10000` and `uid >= 10000` take the same path.
For ruled callers (and pending isolated children when wildcard rules are active),
`tosya_find_user_ruled()` queries the RCU-published policy snapshot, folds target eligibility
(`target >= 10000` and non-self) branchlessly after the lookup, and selects either the original
UID or `uid | POLICY_UID_MASK_BIT`
(bit 30) via `csel`. Because bit 30 lies above `2 * UIDHASH_BITS` for every Linux UID hash table,
the masked UID hashes into the target's own bucket without needing a replacement pool or runtime
hash probing, while never matching a real UID or `INVALID_UID`. If the native lookup still returns
an object when masked, the hook releases it via `free_uid()` and returns `NULL`.

Callers with identical hidden target sets are folded into shared group IDs (`cid[app]`). When at
most 64 distinct rule groups exist, each target slot uses `struct uid_pair64` with an inline
64-bit group mask; otherwise caller masks are interned in `mask_pool`.

## Hiding a package's data directories

A hidden package's presence spans internal data and ART profile directories (`/data/user/<u>/<pkg>`,
`/data/data/<pkg>` sharing `/data/user/0`'s inode, `/data/user_de/<u>/<pkg>`,
`/data/misc/profiles/cur/<u>/<pkg>`, and `/data/misc/profiles/ref/<pkg>`), `/data/app` top-level
metadata, cgroup UID directories (`/sys/fs/cgroup/uid_<n>`, `/sys/fs/cgroup/apps/uid_<n>`, and
`/sys/fs/cgroup/system/uid_<n>`, derived automatically from the active UID policy pairs), and
external storage package directories (`Android/{data,obb,media}/<pkg>` across `/data/media/<u>`,
`/mnt/{user,pass_through,installer,androidwritable}/<u>/emulated/<u>`, `/storage/emulated/<u>`,
and `/mnt/runtime/{default,read,write,full}/emulated/<u>`). Protected parent inodes are resolved
at load, on `KAUX_CMD_REFRESH`, and during preparation of each `RULES` transaction.

Internal package data and ART profile parents use `DIR_SCOPE_PACKAGE` (package relations only)
together with `DIR_STAT_USER_DATA` `i_op->getattr` wrapping, which subtracts each caller group's
precomputed hidden package count (`pkg_hidden`) from `st_nlink`, block-aligned `st_size`
(preserving inline directories), and proportional `st_blocks` in `O(1)` via an RCU-reclaimed
`dir_stat_table`. `/data/app` is registered in a separate `g_stat_pool` (`TOSYA_STAT_MAX = 4`,
mutually exclusive with `g_dir_pool` and tracked across `evict`, `unlock_new_inode`, and
superblock unmount) so `/data/app` stays off `lookup_fast`/`d_lookup`/`d_alloc_parallel` hot
paths while its `i_op->getattr` wrapper subtracts only hidden packages whose `codePath` lives
under `/data/app/` (`KAUX_NAME_F_DATA_APP`, `app_hidden`). Cgroup parents (`/sys/fs/cgroup`,
`/sys/fs/cgroup/apps`, and `/sys/fs/cgroup/system`) use `DIR_SCOPE_UID` so only derived
`uid_<n>` entries are matched and package names or cgroup control files are unaffected.

External storage `Android/{data,obb,media}` parents use `DIR_SCOPE_PACKAGE` (`DIR_STAT_NONE`)
with lookup masking, write blocking (`-EACCES` on `create`/`mkdir`/`mknod`/`symlink`/`link`/`rename`
and `O_CREAT`), and `iterate_dir` callsite `readdir` filtering (falling back to native-verified
`i_fop->iterate_shared` / `iterate` in immutable shared callback slots when `iterate_dir` is partially inlined). Storage
daemons holding supplementary group `AID_MEDIA_RW` (`1023`, e.g. `MediaProvider` running under an
app UID) are exempted selectively on external-storage parents (`filter_readdir != 0`) so backing
FUSE operations always see and mutate real package directories without granting a global `/data`
exemption. While the underlying directory iteration runs, `tosya_dir_iterate_file()` (or
`tosya_dir_iterate_common()`) sets per-task `TOSYA_TAG_IN_READDIR` (bit 54 of `thread_info.flags`)
after snapshotting the caller's app ID so internal FUSE `READDIRPLUS` (`fuse_direntplus_link`)
`d_lookup` calls do not bind real inodes onto negative mask dentries. External-storage and
`DCACHE_OP_HASH` (`FS_CASEFOLD_FL`) parents route lookups through an ASCII case-insensitive
package table (`pkg_ci_pair`) and compute mask VFS hashes through `dir_vfs_hash_live()`
(`parent->d_op->d_hash`), while case-sensitive parents keep the single-cacheline `dir_index`
fast path.

Unprotectable or non-directory paths encountered during discovery are skipped and logged rather
than rejecting the entire transaction. Each guarded inode records its `g_dir_pool` one-based slot
and active capabilities in free high bits `46..59` of `inode->i_data.flags` (`TOSYA_IDATA_*`,
disjoint from Linux `AS_*` `0..25`, SuSFS `33..39`, and Kasumi `40..45`), so hot-path assembly
stubs resolve `g = &g_dir_pool[slot]` in `O(1)` and `evict` / `iterate_dir` remain reliable even
if an external module later wraps `inode->i_op` or `inode->i_fop`. Before copying any `i_op`,
`i_fop`, `d_op`, or `s_op` vector, Tosya verifies that the table and callbacks belong to core
`vmlinux` or `sb->s_type->owner`, splices below `Kasumi` directory wrappers via its exported
lower-layer `i_op` helpers when `Kasumi` wrapped the parent first, and degrades cleanly to
tag-only fast-walk/`d_lookup`/`d_alloc_parallel`/`iterate_dir` coverage when an un-spliceable
wrapper (e.g. `NoMount`) already owns `inode->i_op`. No long-term `igrab()`/`dget()` pin is held,
with automatic dormant/rebind handling across `evict`, `unlock_new_inode`, `d_splice_alias` (with
automatic `d_splice_alias_ops` 3-argument fallback on `>= 6.18` LTO builds, seqlock-verified
superblock-relative dentry-path matching for FUSE-BPF `i_ino == 0` directories, and
`cmpxchg`-guarded restoration restricted strictly to FUSE-BPF `fuse_init_dir()` resets back to
`g->orig` so external stacked VFS wrappers never cycle), and superblock unmount.

At module initialization (`tosya_dir_init()`), the kernel generates a per-boot 128-bit random seed
via `get_random_bytes()` to derive synthetic mask names (`~...` / `uid_~...`, syntactically
disjoint from valid Android package names and cgroup `uid_<digits>`) and 64-bit fingerprints for
each parent's single-cacheline 3-way bucket index (`dir_index.c`). When a ruled caller walks a
hidden name, the lookup hook substitutes the precomputed mask and VFS hash before dcache
consultation so hidden and absent names take the same negative-dentry path.

## Naming an isolated child

An isolated process gets its uid at birth and nothing else says which app it came from:

1. **Birth.** The caller-scoped `commit_creds` callsite hook inside `__sys_setuid`,
   `__sys_setreuid`, `__sys_setresuid`, and `__sys_setfsuid` (plus their `__arm64_sys_set*uid*`
   wrappers when inlined) stores a one-based app tag in bits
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
preset caches, `/data/system/packages.xml` (ABX binary and text XML), `/data/system/users`,
`/data/app`, `/data/media[/<u>[/Android]]` (for late creation or recreation of
`Android/{data,obb,media}` parents), and `/proc/self/mountinfo` (`POLLPRI` for late per-user FUSE
storage mounts), then pushes the resolved UID pairs, hidden package names (with
`KAUX_NAME_F_DATA_APP` flags), and tracked APK `(dev, ino)` records to `tosya.ko` over Generic
Netlink v12.

A readable, empty ruleset clears the active rules. UID policy, the package-name dictionary,
and package relations are submitted together in one `RULES` transaction. The kernel validates
all records and prepares both the policy and directory indexes before publication. A rejected
transaction leaves the complete previous ruleset and its update counters unchanged. Publication
has no failing operations; a lost `END` acknowledgement leaves the sender uncertain whether
the transaction committed and requires confirmation or a complete retry.

APK messages are incremental `ADD`/`DEL` deltas reconciled by `(dev, ino)` with
per-batch status confirmation and single-record retry on partial failure.
After a `DEL`, a cached inode can still point to a parked file operations table. When the
same inode is added again, the kernel recovers its original operations from that table
so that opening the file cannot call the wrapper recursively.

During a KernelSU userspace update, both installations share the same `state/sync.lock` inode.
The daemon advertises `apks-v1` after its PID and manual sync sequence. Its live identity also
records the kernel boot ID and process start time. A boot launcher waits for a temporary
Action lock holder; it accepts a published daemon only when that identity still matches,
so stale lock contents cannot authenticate a reused PID. Action verifies the same identity
before forwarding a signal. With a pending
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

The boot callbacks record the kernel boot ID in `state/boot-id` before insertion. Only a new
kernel boot discards an old handoff. On a soft reboot, `emulated-soft-reboot.sh` creates
`previous-sync.pending`, verifies the daemon's executable and lock file, and sends it one TERM.
The daemon saves its records under the lock. The callback waits up to two seconds for the lock,
then writes its confirmation to `previous-sync` only if the boot stage has not already recorded
a decision. On the same boot ID, the boot stage consumes the confirmation by renaming the
pending restore request over it. The replacement validates the snapshot before using it.
An unconfirmed handoff requires a full device reboot.

During a hot update, if the old daemon lacks transfer support, its identity cannot be verified,
or the lock stays busy for 30 probes, activation requires a full device reboot.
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
Kernel loading is authenticated by `viola` (with embedded `lkmloader`); pass `--debug 1` to
enable diagnostics for 60 seconds after load:

```sh
/system/bin/env -i PATH=/system/bin:/system/xbin \
  /data/adb/modules/tosya/bin/viola load --module-dir /data/adb/modules/tosya --debug 1
```

Runtime state is queried via `KAUX_CMD_STATUS` (`tosya-sync status`), which reports hook and
subsystem flags (`KAUX_F_*`), active APK shadow counts and failures, hidden directory name/guard
counts, update counters, and `last_error`.

## Trust

- Release packages verify `files.list` and per-file `.sha256` sidecars via `verify.sh` (`SKIPUNZIP=1`)
  before executing any packaged binary, rejecting corrupted, missing, extra, or duplicate ZIP entries.
- `viola` (`shared/viola/`, `src/tools/viola/`, and `src/auth.c`) authenticates the detached OpenPGP v4
  NIST P-521 ECDSA-SHA512 signature (`viola.sig`) over `viola.manifest`, ELF `.note.viola` /
  `.note.viola.loader` build identities, `viola.pgp`, `customize.sh` / `verify.sh`, and canonical
  `module.prop` metadata across install, `lkmloader`-bound kernel insertion, daemon launch, and every
  `tosya-sync` synchronization pass.
- Kernel admission (`src/auth.c`) pins `finit_module`/`init_module` and `KAUX_CMD_VIOLA` to the exact
  `bin/viola` executable (`svc #0` from `viola`'s `.text` VMA with read-only system/Bionic executable
  VMAs), verifies canonical `/data/adb/modules/tosya` dentry ancestry and `module.prop` in both the
  caller's and PID 1's global mount namespaces (`LOOKUP_NO_SYMLINKS`), and clears active hiding rules
  automatically if an authenticated `tosya-sync` session loses canonical module integrity.
- The Generic Netlink family `tosya` sets `GENL_ADMIN_PERM` on every command. For `BATCH`, the
  handler checks the sender before enforcing the 4-byte `COUNT` and 32 KiB `RECORDS` limit.
  If either length is invalid, the owner's stream closes and `END` cannot publish a partial set.
- Nothing the kernel reads comes from an app-writable path; the per-boot 128-bit mask/fingerprint
  key stays internal to kernel memory and is never exported over Netlink.
- The identity tag uses bits 40..53 (app ID), bit 54 (`TOSYA_TAG_IN_READDIR` during guarded
  `iterate_shared`/`iterate`), and bit 55 (`TOSYA_TAG_PENDING`) of `thread_info.flags`, updated
  with `cmpxchg` to preserve concurrent kernel `TIF_*` mutations.
- Timing indistinguishability is not guaranteed on all hardware; verify with `uidbench` on the
  target kernel.

## Protocol

Little-endian Generic Netlink v12 is defined in `src/include/kaux.h`. Family name
is `tosya`. Both sides reject mismatched versions with `-EPROTONOSUPPORT`.
A changed kernel module requires a full device reboot. There is no v11 fallback.

A RULES transaction replaces the UID policy and all package and derived UID
directory relations. BEGIN carries `kaux_rule_counts`, declaring UID relations,
dictionary entries and package relations. BATCH carries SECTION, COUNT and RECORDS.
Sections arrive in order, UIDs, names, then package relations. Each `kaux_name_rec`
carries a sequential one-based `name_id`, 16-bit `name_len`, and 16-bit `flags`
(`KAUX_NAME_F_DATA_APP` = `0x1`, unknown flag bits rejected with `-EINVAL`),
followed by 4-byte-padded name bytes. Package relations reference dictionary IDs.
END requires every declared record before preparing both kernel snapshots.
Preparation pins the currently discovered parent paths and includes new parents
in the candidate index budget, skipping individual unprotectable or non-directory
paths so one bad entry cannot block the whole ruleset. Their guards are installed
only during publication, where `dir_compat` readers drain once per transaction
before clearing `IOP_FASTPERM` on newly guarded directories. An allocation or
index-budget error discards the candidate without publishing a partial directory
set.

All validation and allocation complete before publication. A rejected, incomplete
or expired transaction frees its candidate and retains the active rules and their
generation. The final publication stage cannot fail. UID and directory pointers
are published in sequence, so this guarantee concerns failed updates and does
not promise simultaneous observations across separate concurrent lookups.
Five seconds of inactivity expires an owned stream. Other senders cannot modify
or abort it.

APKS remains an incremental add/drop ledger with 24-byte records. The kernel sets
`KAUX_F_APKS_PENDING` before changing it, and END recounts the table and clears the
pending bit. APK retry does not resend an already confirmed RULES transaction.

`kaux_status` is 96 bytes and includes active package-name, package-relation,
UID-relation and total directory-relation counts, index bytes, rules generation,
attempt count, failure stage and signed errno. Successful RULES publication clears
its previous failure. `last_error` remains the independent kernel capability
diagnostic. The status display reports capabilities separately from synchronization.

| Resource | Limit |
| --- | --- |
| UID relations | 65,536 |
| Package relations | 65,536 |
| Derived UID directory relations | 65,536 |
| Combined directory relations | 131,072 |
| Unique names | 65,535 |
| Grouped directory relations | 131,072 |
| Parent directory indexes per generation | 64 MiB |
| Caller rule groups in UID policy | 4,096 |
| APK/library records | 65,536 |
| Protected parent directories | 1,024 (+ 4 stat-only) |
| Netlink batch payload | 32 KiB |

Names are interned before relationship capacity is checked. A reused package name
occupies one dictionary entry, and identical caller/name relations are deduplicated.
The name index remains 16-bit with zero reserved. Allocation follows actual input
sizes and is bounded separately from the record count.

The synchronizer commits its cached snapshot only after confirmed publication.
Capacity and input errors wait for changed inputs or a manual request. Failed HMA
configuration and package-database reads preserve the active rules and report failure
instead of treating a cached input as a successful refresh. Temporary
errors retain the 2, 4, 8, 10 second retry sequence. Repeated identical failures are
logged once until recovery. APK errors retain their independent retry state.
While new rules are rejected, the retry timer continues toward the complete APK
target saved for the last confirmed generation before the first DEL. This retains
ADDs that have not yet been sent when a DEL fails. It does not rebuild that target
from rejected inputs. Soft-reboot callbacks verify the recorded boot ID and process start time
before sending TERM to the daemon.

The running `sync.lock` first line remains `pid sequence apks-v1`. Manual requests
are serialized through `manual.lock` and atomically written to `manual.request`
with the target daemon PID and a fresh 128-bit request ID. Before reading inputs,
the daemon captures the request ID; the second lock-file line reports
`result-v2 ID ok|failed` for that request. Action accepts only its own successful
result, so a completion arriving after a timeout cannot acknowledge a later request.
Failure, timeout and an old daemon without a matching result remain unsuccessful.
A third line, `daemon-v1 BOOT_ID START_TICKS`, binds the live daemon identity to the
current kernel boot and process lifetime. APK handoff snapshots retain their existing
format and replace the live-daemon lines when the daemon retires.

#!/usr/bin/env python3
"""Compile the production BEGIN/BATCH/END handlers against a deterministic kernel shim."""
from pathlib import Path
import subprocess
import os

root = Path(__file__).resolve().parents[1]
source = (root / 'src/netlink.c').read_text()
start = source.index('static int kaux_begin(')
end = source.index('static int kaux_ping(')
handlers = source[start:end]
status_source = (root / 'src/status.c').read_text()
status_handlers = status_source[status_source.index('static struct kaux_status g_status'):]
assert all(
    ('static int ' + name + '(') in handlers
    for name in ['kaux_begin', 'kaux_batch', 'kaux_end', 'kaux_batch_apks', 'kaux_batch_names', 'kaux_batch_policy']
)
out = root / '.scratch/tests/netlink'
out.mkdir(parents=True, exist_ok=True)
shim = r'''
#include <stdint.h>
#include <stdbool.h>
#include <stdlib.h>
#include <string.h>
#include <stdio.h>
#include <assert.h>
#include <errno.h>
#include "kaux.h"
typedef uint8_t u8;
typedef uint32_t u32;
typedef uint64_t u64;
struct sk_buff { int unused; };
struct nlattr { const void *data; u32 len; };
struct genl_info { u32 snd_portid; struct nlattr *attrs[KAUX_ATTR_MAX + 1]; };
static const void *nla_data(const struct nlattr *a) { return a->data; }
static u32 nla_len(const struct nlattr *a) { return a->len; }
static u32 nla_get_u32(const struct nlattr *a) { u32 v = 0; memcpy(&v, a->data, sizeof(v)); return v; }
#define HZ 100
#define GFP_KERNEL 0
#define KAUX_POLICY_BYTES (4u * 1024u * 1024u)
#define pr_info(...) ((void)0)
#define pr_warn(...) ((void)0)
#define kvcalloc(n,s,f) calloc(n,s)
#define kvfree(p) free(p)
#define time_before(a,b) ((long)((a)-(b)) < 0)
static unsigned long jiffies;
static int g_stream_lock, g_apply_lock;
static void mutex_lock(int *m) { assert(!*m); *m = 1; }
static void mutex_unlock(int *m) { assert(*m); *m = 0; }
static bool g_open;
static u32 g_owner, g_kind, g_offered, g_failed, g_policy_words, g_policy_cap;
static unsigned long g_deadline;
static u32 *g_policy;
static u32 policy_n;
static int policy_rc;
static u32 seen_dev;
static u64 seen_ino;
static int kaux_version(struct genl_info *i) { (void)i; return 0; }
static int policy_apply(const u32 *p, u32 n) { (void)p; if (policy_rc) return policy_rc; policy_n = n; return 0; }
static int g_apk_stream_locked;
static void tosya_apk_stream_lock(void) { assert(!g_apk_stream_locked); g_apk_stream_locked = 1; }
static void tosya_apk_stream_unlock(void) { assert(g_apk_stream_locked); g_apk_stream_locked = 0; }
static int tosya_apk_stream_locked(u32 op, u32 uid, u32 dev, u64 ino) { assert(g_apk_stream_locked); (void)op; (void)uid; seen_dev = dev; seen_ino = ino; return !ino ? -EINVAL : 0; }
static u32 tosya_apk_stream_finish(void) { return 1; }
static u32 n_reset, n_added, n_apply, n_reapply, n_refresh, n_uid_pairs, hidden_names = 7, hidden_guards = 6;
static void tosya_dir_names_reset(void) { n_reset++; }
static int tosya_dir_name_add(u32 caller, const u8 *name, u32 len) { (void)caller; (void)name; (void)len; n_added++; return 0; }
static void tosya_dir_uid_pairs(const u32 *pairs, u32 words) { (void)pairs; n_uid_pairs = words / 2u; }
static int tosya_dir_names_apply(void) { n_apply++; return 0; }
static int tosya_dir_names_reapply(void) { n_reapply++; return 0; }
static void tosya_dir_refresh(void) { n_refresh++; }
static u32 tosya_dir_name_count(void) { return hidden_names; }
static u32 tosya_dir_guard_count(void) { return hidden_guards; }
static void tosya_dir_guard_counts(u32 *live, u32 *dormant) { *live = hidden_guards; *dormant = 0; }
'''
main = r'''
static int begin(u32 owner, u32 kind) {
  struct nlattr a = { .data = &kind, .len = sizeof(kind) };
  struct genl_info i = { .snd_portid = owner };
  i.attrs[KAUX_ATTR_KIND] = &a;
  return kaux_begin(NULL, &i);
}
static int batch(u32 owner, u32 count, const void *buf, u32 len) {
  struct nlattr ac = { .data = &count, .len = sizeof(count) };
  struct nlattr ar = { .data = buf, .len = len };
  struct genl_info i = { .snd_portid = owner };
  i.attrs[KAUX_ATTR_COUNT] = &ac;
  if (buf != NULL || len != 0u)
    i.attrs[KAUX_ATTR_RECORDS] = &ar;
  return kaux_batch(NULL, &i);
}
static int end_flags(u32 owner, u32 flags) {
  struct nlattr af = { .data = &flags, .len = sizeof(flags) };
  struct genl_info i = { .snd_portid = owner };
  if (flags != 0u)
    i.attrs[KAUX_ATTR_FLAGS] = &af;
  return kaux_end(NULL, &i);
}
static int end(u32 owner) { return end_flags(owner, 0u); }

int main(void) {
  _Static_assert(sizeof(struct kaux_status) == 60, "status ABI");
  _Static_assert(sizeof(struct kaux_policy_rec) == 8, "policy rec ABI");
  _Static_assert(sizeof(struct kaux_apk_rec) == 24, "apk rec ABI");
  _Static_assert(sizeof(struct kaux_name_rec) == 8, "name rec ABI");
  _Static_assert(KAUX_FAMILY_VERSION == 10u, "family version 10");
  _Static_assert(KAUX_KIND_MAX == 2u, "contiguous stream kinds");

  /* Unknown kind is rejected immediately at BEGIN and leaves no stream open. */
  assert(begin(7, KAUX_KIND_MAX + 1u) == -EINVAL && end(7) == -EPERM);

  /* Owner isolation & busy refusal while a stream is open. */
  assert(begin(7, KAUX_KIND_POLICY) == 0);
  assert(begin(8, KAUX_KIND_POLICY) == -EBUSY);
  assert(batch(8, 0, NULL, 0) == -EPERM && end(8) == -EPERM);
  policy_n = 99;
  assert(end(7) == 0 && policy_n == 0 && g_status.policy_updates == 1 && n_reapply == 1);

  /* 8-byte policy records copy directly into g_policy. */
  struct kaux_policy_rec pol[2] = { { 10123u, 10124u }, { 10123u, 10125u } };
  assert(begin(7, KAUX_KIND_POLICY) == 0 && batch(7, 2, pol, sizeof(pol)) == 0 && end(7) == 0);
  assert(policy_n == 2 && g_status.policy_updates == 2 && n_reapply == 2 && n_uid_pairs == 2);

  /* Missing COUNT must discard the owner's staged prefix and leave the published set alone. */
  struct nlattr records = { .data = &pol[1], .len = sizeof(pol[1]) };
  struct genl_info bad = { .snd_portid = 7 };
  bad.attrs[KAUX_ATTR_RECORDS] = &records;
  assert(begin(7, KAUX_KIND_POLICY) == 0 && batch(7, 1, pol, sizeof(pol[0])) == 0);
  assert(kaux_batch(NULL, &bad) == -EINVAL);
  assert(end(7) == -EPERM);
  assert(policy_n == 2 && g_status.policy_updates == 2 && n_reapply == 2 && n_uid_pairs == 2);

  /* A new owner can start immediately and a malformed batch from the old owner cannot abort it. */
  assert(begin(8, KAUX_KIND_POLICY) == 0);
  assert(kaux_batch(NULL, &bad) == -EPERM);

  /* Deferred dir reapply skips intermediate reapply when NAMES follows. */
  assert(end_flags(8, KAUX_END_F_DEFER_DIR) == 0);
  assert(g_status.policy_updates == 3 && n_reapply == 2);

  /* Other invalid attribute lengths reaching the handler abort the same way. */
  u32 count = 1;
  struct nlattr short_count = { .data = &count, .len = sizeof(count) - 1 };
  bad.attrs[KAUX_ATTR_COUNT] = &short_count;
  assert(begin(7, KAUX_KIND_POLICY) == 0 && kaux_batch(NULL, &bad) == -EINVAL && end(7) == -EPERM);
  static u8 oversized[KAUX_BATCH_BYTES + 1];
  assert(begin(7, KAUX_KIND_POLICY) == 0 && batch(7, 1, oversized, sizeof(oversized)) == -EINVAL);
  assert(end(7) == -EPERM && g_status.policy_updates == 3);

  /* Rejected policy returns error and preserves previous uid_pairs and policy_updates. */
  policy_rc = -ENOSPC;
  assert(begin(7, KAUX_KIND_POLICY) == 0 && end(7) == -ENOSPC && g_status.policy_updates == 3 && n_reapply == 2);
  policy_rc = 0;

  /* Fixed 24-byte APK records with native 64-bit ino and zero-pad enforcement. */
  struct kaux_apk_rec apk = {
    .ino = 0x12345678abcdef01ULL,
    .op = KAUX_OP_ADD,
    .uid = 10123u,
    .dev = 64820u,
    .pad = 0u,
  };
  /* An interrupted BATCH has already applied records but END has not counted them.
   * Taking over an expired stream for a different kind cannot validate the count. */
  struct kaux_status st;
  assert(begin(7, KAUX_KIND_APKS) == 0 && batch(7, 1, &apk, sizeof(apk)) == 0);
  tosya_status_get(&st);
  assert(seen_ino == apk.ino && st.apk_inodes == 0 && (st.flags & KAUX_F_APKS_PENDING));
  jiffies += 6 * HZ;
  assert(begin(8, KAUX_KIND_POLICY) == 0 && end(8) == 0);
  tosya_status_get(&st);
  assert(st.flags & KAUX_F_APKS_PENDING);
  assert(begin(7, KAUX_KIND_APKS) == 0 && batch(7, 1, &apk, sizeof(apk)) == 0 && end(7) == 0);
  tosya_status_get(&st);
  assert(st.apk_inodes == 1 && !(st.flags & KAUX_F_APKS_PENDING));
  assert(seen_dev == 64820u && seen_ino == 0x12345678abcdef01ULL && st.apk_failed == 0);
  apk.ino = 0u;
  assert(begin(7, KAUX_KIND_APKS) == 0 && batch(7, 1, &apk, sizeof(apk)) == 0 && end(7) == -EIO);
  assert(g_status.apk_failed == 1 && !(g_status.flags & KAUX_F_APKS_PENDING));
  apk.ino = 1u;
  apk.pad = 1u;
  assert(begin(7, KAUX_KIND_APKS) == 0 && batch(7, 1, &apk, sizeof(apk)) == -EINVAL);
  assert(end(7) == -EPERM); /* malformed batch aborted the stream */
  assert(!(g_status.flags & KAUX_F_APKS_PENDING));
  struct kaux_apk_rec partial[2] = { apk, apk };
  partial[0].pad = 0;
  assert(begin(7, KAUX_KIND_APKS) == 0 && batch(7, 2, partial, sizeof(partial)) == -EINVAL);
  assert(seen_ino == 1 && end(7) == -EPERM && (g_status.flags & KAUX_F_APKS_PENDING));

  /* Empty vs non-empty count/records mismatch is rejected and aborts the stream. */
  assert(begin(7, KAUX_KIND_APKS) == 0 && batch(7, 1, NULL, 0) == -EINVAL && end(7) == -EPERM);
  assert(begin(7, KAUX_KIND_APKS) == 0 && batch(7, 0, &apk, sizeof(apk)) == -EINVAL && end(7) == -EPERM);
  assert(begin(7, KAUX_KIND_POLICY) == 0 && batch(7, 0, NULL, 0) == 0 && end(7) == 0);

  /* Hidden names: 8-byte header (no op) + 4-byte padded bytes; trailing garbage refused. */
  u8 nbuf[24];
  struct kaux_name_rec nr = { .caller = 10123u, .name_len = 14u };
  memset(nbuf, 0, sizeof(nbuf));
  memcpy(nbuf, &nr, sizeof(nr));
  memcpy(nbuf + sizeof(nr), "com.hidden.one", 14u);
  u32 reset_before = n_reset;
  u32 refresh_before = n_refresh;
  assert(begin(7, KAUX_KIND_NAMES) == 0 && n_reset == reset_before + 1);
  assert(batch(7, 1, nbuf, sizeof(nbuf)) == 0 && n_added == 1);
  assert(end(7) == 0 && n_apply == 1 && g_status.names_updates == 1 && n_refresh == refresh_before);
  assert(hidden_names == 7 && hidden_guards == 6);

  /* Trailing bytes after count records are refused and abort the stream. */
  u8 bad_nbuf[28];
  memset(bad_nbuf, 0, sizeof(bad_nbuf));
  memcpy(bad_nbuf, nbuf, sizeof(nbuf));
  assert(begin(7, KAUX_KIND_NAMES) == 0 && batch(7, 1, bad_nbuf, sizeof(bad_nbuf)) == -EINVAL);
  assert(begin(8, KAUX_KIND_POLICY) == 0); /* aborted stream lets next owner in */
  jiffies += 6 * HZ;
  assert(begin(9, KAUX_KIND_POLICY) == 0); /* abandoned stream expires */
  assert(end(9) == 0);
  assert(!g_stream_lock && !g_apply_lock && !g_apk_stream_locked);
  free(g_policy);
  puts("PASS production netlink handlers: v10 typed NLA, 60B status, 24B apk rec, 8B name rec, defer dir, policy error propagation, owner isolation, timeout, malformed batch");
}
'''
file = out / 'probe.c'
file.write_text(shim + status_handlers + handlers + main)
assert handlers in file.read_text(), 'the tested handler source must be the production source'
subprocess.run([os.environ.get('CC', 'cc'), '-std=c11', '-I' + str(root / 'src/include'), str(file), '-o', str(out / 'probe')], check=True)
subprocess.run([str(out / 'probe')], check=True, timeout=10)

for major, minor in [(253, 52), (0, 17), (8, 257), (4095, 1048575)]:
    encoded = ((minor & 255) | (major << 8) | ((minor & ~255) << 12)) & 0xffffffff
    assert encoded == os.makedev(major, minor)
    assert (((encoded >> 8) & 4095), ((encoded & 255) | ((encoded >> 12) & 0xfff00))) == (major, minor)
print("PASS new_encode_dev round trips high minors")

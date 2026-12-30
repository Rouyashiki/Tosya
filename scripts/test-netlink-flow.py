#!/usr/bin/env python3
"""Exercise production v12 handlers with deterministic allocation and stream faults."""
from pathlib import Path
import os
import subprocess

root = Path(__file__).resolve().parents[1]
source = (root / "src/netlink.c").read_text()
handlers = source[source.index("static DEFINE_MUTEX"):source.index("static int kaux_ping(")]
status = (root / "src/status.c").read_text()
status = status[status.index("static struct kaux_status"):]
out = root / "build/netlink-test"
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
typedef uint16_t u16;
typedef uint32_t u32;
struct sk_buff { int unused; };
struct nlattr { const void *data; u32 len; };
struct genlmsghdr { u8 version; };
struct genl_info { u32 snd_portid; struct genlmsghdr *genlhdr; struct nlattr *attrs[KAUX_ATTR_MAX+1]; };
struct genl_family { int unused; };
struct work_struct { int unused; };
struct delayed_work { struct work_struct work; };
static void *system_wq;
#define DECLARE_DELAYED_WORK(n,f) struct delayed_work n
#define DEFINE_MUTEX(n) int n
#define HZ 100
#define GFP_KERNEL 0
#define TOSYA_APP_MIN 10000u
#define TOSYA_APP_SPAN 10000u
#define pr_warn(...) ((void)0)
#define time_before(a,b) ((long)((a)-(b)) < 0)
static unsigned long jiffies;
static int fail_alloc, allocations, frees;
static void *test_alloc(size_t n, size_t s) {
 if (fail_alloc && --fail_alloc == 0) return NULL;
 void *p=calloc(n,s); if(p) allocations++; return p;
}
static void test_free(void *p) { if(p) frees++; free(p); }
#define kvcalloc(n,s,f) test_alloc(n,s)
#define kvmalloc(n,f) test_alloc(1,n)
#define kvfree(p) test_free(p)
static void mutex_lock(int *m) { assert(!*m); *m=1; }
static void mutex_unlock(int *m) { assert(*m); *m=0; }
static void mod_delayed_work(void *w, struct delayed_work *d, unsigned long t) { (void)w;(void)d;(void)t; }
static const void *nla_data(const struct nlattr *a) { return a->data; }
static u32 nla_len(const struct nlattr *a) { return a->len; }
static u32 nla_get_u32(const struct nlattr *a) { u32 n; memcpy(&n,a->data,4);return n; }
static bool tosya_package_name_ok(const u8 *s,u32 n) { return n && s[0]=='c'; }
static u32 hidden_names, hidden_guards=8, staged, active_policy,active_pairs, staged_data_app;
static int add_rc,policy_rc,dir_rc;
struct policy { u32 pairs; };
struct dir_transaction { u32 pairs,uids; };
static struct policy candidate;
static struct dir_transaction directory;
static u32 policy_aborts;
static u32 tosya_dir_name_count(void) {return hidden_names;}
static void tosya_dir_guard_counts(u32 *l,u32 *d) {*l=hidden_guards;*d=0;}
static bool conflict_blocked;
static bool tosya_conflict_blocked(void) {return conflict_blocked;}
static bool catalog_ready=true;
static int auth_rc;
static bool tosya_auth_catalog_ready(void) {return catalog_ready;}
static int tosya_auth_admit_caller(bool allow_viola) {(void)allow_viola;return auth_rc;}
static void tosya_dir_names_reset(void) {staged=0;staged_data_app=0;}
static void tosya_dir_refresh(void) {}
static int tosya_dir_name_add_flags(u32 c,const u8 *n,u32 l,u16 f) {(void)c;(void)n;(void)l;if(add_rc)return add_rc;if(f&KAUX_NAME_F_DATA_APP)staged_data_app++;staged++;return 0;}
static int policy_prepare(const u32 *p,u32 n,struct policy **out) {(void)p;if(policy_rc)return policy_rc;candidate.pairs=n;*out=&candidate;return 0;}
static void policy_commit(struct policy *p) {active_policy=p->pairs;}
static void policy_abort(struct policy *p) {(void)p;policy_aborts++;}
static int tosya_dir_rules_prepare(const u32 *p,u32 n,struct dir_transaction **out) {(void)p;if(dir_rc)return dir_rc;directory.pairs=staged;directory.uids=n;*out=&directory;return 0;}
static void tosya_dir_rules_counts(const struct dir_transaction *d,u32 *n,u32 *p,u32 *u,u32 *t,u32 *b) {*n=d->pairs!=0;*p=d->pairs;*u=d->uids;*t=*p+*u;*b=4096;}
static void tosya_dir_rules_commit(struct dir_transaction *d) {active_pairs=d->pairs+d->uids;hidden_names=d->pairs!=0;}
static int apk_locked;
static u32 apk_calls;
static void tosya_apk_stream_lock(void) {assert(!apk_locked);apk_locked=1;}
static void tosya_apk_stream_unlock(void) {assert(apk_locked);apk_locked=0;}
static int tosya_apk_stream_locked(u32 op,u32 uid,u32 dev,uint64_t ino) {(void)op;(void)uid;(void)dev;assert(apk_locked);apk_calls++;return ino ? 0 : -EINVAL;}
static u32 tosya_apk_stream_finish(void) {return 1;}
'''
main = r'''
static struct genlmsghdr gh = { .version=12 };
static int begin(u32 owner,u32 uids,u32 names,u32 pairs) {
 u32 kind=KAUX_KIND_RULES;
 struct kaux_rule_counts c={uids,names,pairs};
 struct nlattr ak={&kind,4},ac={&c,sizeof(c)};
 struct genl_info i={.snd_portid=owner,.genlhdr=&gh};
 i.attrs[KAUX_ATTR_KIND]=&ak;i.attrs[KAUX_ATTR_COUNTS]=&ac;
 return kaux_begin(NULL,&i);
}
static int batch(u32 owner,u32 section,u32 count,const void *p,u32 len) {
 struct nlattr as={&section,4},ac={&count,4},ar={p,len};
 struct genl_info i={.snd_portid=owner,.genlhdr=&gh};
 i.attrs[KAUX_ATTR_SECTION]=&as;i.attrs[KAUX_ATTR_COUNT]=&ac;i.attrs[KAUX_ATTR_RECORDS]=&ar;
 return kaux_batch(NULL,&i);
}
static int end(u32 owner) {struct genl_info i={.snd_portid=owner,.genlhdr=&gh};return kaux_end(NULL,&i);}
static int fill(u32 owner) {
 struct kaux_policy_rec p={10123,10124};
 unsigned char bytes[12]={0};
 struct kaux_name_rec n={1,3,KAUX_NAME_F_DATA_APP};
 struct kaux_name_pair r={10123,1};
 memcpy(bytes,&n,8);memcpy(bytes+8,"com",3);
 int rc=batch(owner,KAUX_SECTION_UIDS,1,&p,sizeof(p));
 if(!rc)rc=batch(owner,KAUX_SECTION_NAMES,1,bytes,sizeof(bytes));
 if(!rc)rc=batch(owner,KAUX_SECTION_RELATIONS,1,&r,sizeof(r));
 return rc;
}
static void same(u32 generation,u32 uids,u32 pairs) {
 assert(g_status.rules_generation==generation);
 assert(active_policy==uids && active_pairs==pairs);
 assert(!g_open);
 assert(allocations==frees);
}
int main(void) {
 _Static_assert(sizeof(struct kaux_status)==96,"v12 status");
 _Static_assert(sizeof(struct kaux_name_rec)==8,"v12 name rec");
 assert(begin(7,1,1,1)==0 && fill(7)==0);
 assert(staged_data_app==1);
 assert(active_policy==0 && active_pairs==0);
 assert(end(8)==-EPERM && g_open);
 assert(end(7)==0);
 same(1,1,2);
 assert(g_status.package_pairs==1 && g_status.uid_pairs==1);
 assert(g_status.rules_errno==0 && g_status.index_bytes==4096);
 assert(begin(7,1,1,1)==0 && fill(7)==0);
 dir_rc=-ENOMEM;
 assert(end(7)==-ENOMEM);
 assert(policy_aborts==1 && g_status.rules_stage==KAUX_RULE_STAGE_DIRECTORY);
 same(1,1,2);
 dir_rc=0;
 assert(begin(7,1,1,1)==0 && fill(7)==0);
 policy_rc=-ENOSPC;
 assert(end(7)==-ENOSPC);
 same(1,1,2);
 policy_rc=0;
 assert(begin(7,1,1,1)==0);
 add_rc=-ENOMEM;
 assert(fill(7)==-ENOMEM);
 same(1,1,2);
 add_rc=0;
 assert(begin(7,1,1,1)==0 && end(7)==-EINVAL);
 same(1,1,2);
 for(int at=1;at<=3;at++) {
  fail_alloc=at;
  int rc=begin(7,1,1,1);
  if(!rc)rc=fill(7);
  assert(rc==-ENOMEM);
  fail_alloc=0;
  same(1,1,2);
 }
 assert(begin(7,KAUX_MAX_UID_PAIRS+1,0,0)==-E2BIG);
 assert(begin(7,0,KAUX_MAX_NAMES+1,0)==-E2BIG);
 assert(begin(7,0,1,KAUX_MAX_PACKAGE_PAIRS+1)==-E2BIG);
 same(1,1,2);
 assert(begin(7,1,1,1)==0);
 assert(begin(8,0,0,0)==-EBUSY);
 struct kaux_name_pair bad={10123,0};
 assert(batch(8,2,1,&bad,8)==-EPERM && g_open);
 assert(batch(7,2,1,&bad,8)==-EINVAL);
 same(1,1,2);
 assert(begin(7,0,1,1)==0);
 unsigned char names[12]={0};
 struct kaux_name_rec n={2,3,0};memcpy(names,&n,8);memcpy(names+8,"com",3);
 assert(batch(7,1,1,names,12)==-EINVAL);
 same(1,1,2);
 /* Unknown dictionary name flag bits are rejected strictly. */
 n.name_id=1;n.flags=0x2u;memcpy(names,&n,8);
 assert(begin(7,0,1,0)==0 && batch(7,1,1,names,12)==-EINVAL);
 same(1,1,2);
 n.flags=0;

 /* Attribute widths and payload limits abort only the owner's candidate. */
 struct kaux_policy_rec pair={10123,10124};
 u32 count_bad=1,section_bad=KAUX_SECTION_UIDS;
 struct nlattr cb={&count_bad,3},sb={&section_bad,4},rb={&pair,sizeof(pair)};
 struct genl_info malformed={.snd_portid=7,.genlhdr=&gh};
 malformed.attrs[KAUX_ATTR_COUNT]=&cb;
 malformed.attrs[KAUX_ATTR_SECTION]=&sb;
 malformed.attrs[KAUX_ATTR_RECORDS]=&rb;
 assert(begin(7,1,0,0)==0);
 assert(kaux_batch(NULL,&malformed)==-EINVAL);
 same(1,1,2);
 cb.len=4;sb.len=3;
 assert(begin(7,1,0,0)==0);
 assert(kaux_batch(NULL,&malformed)==-EINVAL);
 same(1,1,2);
 static unsigned char oversized[KAUX_BATCH_BYTES+1];
 assert(begin(7,1,0,0)==0);
 assert(batch(7,0,1,oversized,sizeof(oversized))==-EINVAL);
 same(1,1,2);
 /* A valid dictionary followed by an invalid reference never publishes. */
 n.name_id=1;memcpy(names,&n,8);
 assert(begin(7,0,1,1)==0 && batch(7,1,1,names,12)==0);
 bad.name_id=2;
 assert(batch(7,2,1,&bad,8)==-EINVAL);
 same(1,1,2);
 /* Sections cannot move backward, including empty section records. */
 assert(begin(7,0,1,0)==0 && batch(7,1,1,names,12)==0);
 assert(batch(7,0,0,NULL,0)==-EINVAL);
 same(1,1,2);
 /* Empty batches cannot smuggle bytes, and truncated names cannot overread. */
 assert(begin(7,0,0,0)==0 && batch(7,0,0,&pair,1)==-EINVAL);
 same(1,1,2);
 assert(begin(7,0,1,0)==0 && batch(7,1,1,names,11)==-EINVAL);
 same(1,1,2);
 assert(begin(7,0,1,0)==0 && batch(7,1,1,names,7)==-EINVAL);
 same(1,1,2);
 /* BEGIN counts must have the entire declared wire structure. */
 u32 malformed_kind=KAUX_KIND_RULES;
 struct kaux_rule_counts declared={1,1,1};
 struct nlattr kb={&malformed_kind,4},db={&declared,sizeof(declared)-1};
 struct genl_info malformed_begin={.snd_portid=7,.genlhdr=&gh};
 malformed_begin.attrs[KAUX_ATTR_KIND]=&kb;
 malformed_begin.attrs[KAUX_ATTR_COUNTS]=&db;
 assert(kaux_begin(NULL,&malformed_begin)==-EINVAL);
 same(1,1,2);
 assert(g_status.policy_updates==1 && g_status.names_updates==1);
 assert(begin(7,0,0,0)==0);
 jiffies+=6*HZ;
 assert(end(7)==-ETIMEDOUT);
 same(1,1,2);
 assert(begin(7,1,1,1)==0);
 jiffies+=6*HZ;kaux_expiry(NULL);
 same(1,1,2);
 assert(g_status.rules_errno==-ETIMEDOUT);
 gh.version=11;
 assert(begin(7,0,0,0)==-EPROTONOSUPPORT);
 gh.version=12;
 assert(begin(7,0,0,0)==0 && end(7)==0);
 same(2,0,0);
 assert(!g_status.rules_errno && !g_status.hidden_failed);
 /* Incremental APK behavior is unchanged and independent of RULES. */
 u32 kind=KAUX_KIND_APKS,count=1;
 struct nlattr ak={&kind,4};
 struct genl_info i={.snd_portid=7,.genlhdr=&gh};i.attrs[KAUX_ATTR_KIND]=&ak;
 assert(kaux_begin(NULL,&i)==0);
 struct kaux_apk_rec apk={.ino=2,.uid=10123};
 struct nlattr ac={&count,4},ar={&apk,sizeof(apk)};
 i.attrs[KAUX_ATTR_COUNT]=&ac;i.attrs[KAUX_ATTR_RECORDS]=&ar;
 assert(kaux_batch(NULL,&i)==0);
 assert(g_status.flags & KAUX_F_APKS_PENDING);
 assert(end(7)==0 && !(g_status.flags & KAUX_F_APKS_PENDING));
 assert(g_status.apk_updates==1);

 /* An invalid second APK record prevents every mutation in that batch.
  * An earlier valid batch remains pending until a subsequent recount. */
 struct kaux_apk_rec apks[2]={{.ino=3,.uid=10123},{.ino=4,.uid=10123,.pad=1}};
 i.attrs[KAUX_ATTR_COUNT]=NULL;i.attrs[KAUX_ATTR_RECORDS]=NULL;
 assert(kaux_begin(NULL,&i)==0);
 count=1;ar.data=&apk;ar.len=sizeof(apk);
 i.attrs[KAUX_ATTR_COUNT]=&ac;i.attrs[KAUX_ATTR_RECORDS]=&ar;
 assert(kaux_batch(NULL,&i)==0 && apk_calls==2);
 count=2;ar.data=apks;ar.len=sizeof(apks);
 assert(kaux_batch(NULL,&i)==-EINVAL && apk_calls==2);
 assert(end(7)==-EPERM && g_status.apk_updates==1);
 assert(g_status.flags & KAUX_F_APKS_PENDING);
 i.attrs[KAUX_ATTR_COUNT]=NULL;i.attrs[KAUX_ATTR_RECORDS]=NULL;
 assert(kaux_begin(NULL,&i)==0 && end(7)==0);
 assert(!(g_status.flags & KAUX_F_APKS_PENDING) && g_status.apk_updates==2);
 struct kaux_status st;
 tosya_status_get(&st);
 assert(!(st.flags & KAUX_F_CONFLICT_BLOCKED));
 conflict_blocked=true;
 tosya_status_get(&st);
 assert(st.flags & KAUX_F_CONFLICT_BLOCKED);
 assert(st.flags & KAUX_F_VIOLA_VERIFIED);
 conflict_blocked=false;
 catalog_ready=false;
 tosya_status_get(&st);
 assert(!(st.flags & KAUX_F_VIOLA_VERIFIED));
 catalog_ready=true;
 auth_rc=-EKEYREJECTED;
 assert(begin(7,1,1,1)==-EKEYREJECTED && !g_open);
 assert(batch(7,0,0,NULL,0)==-EKEYREJECTED);
 assert(end(7)==-EKEYREJECTED);
 {
  struct genl_info ri={.snd_portid=7,.genlhdr=&gh};
  assert(kaux_refresh(NULL,&ri)==-EKEYREJECTED);
 }
 auth_rc=0;
 /* Kernel Viola integrity loss clears active rules and discards in-flight streams safely. */
 assert(begin(7,1,1,1)==0 && fill(7)==0 && end(7)==0);
 same(3,1,2);
 assert(begin(7,1,1,1)==0 && fill(7)==0 && g_open);
 dir_rc=-ENOMEM;
 tosya_netlink_clear_rules();
 assert(policy_aborts==2);
 same(3,1,2);
 dir_rc=0;
 assert(begin(7,1,1,1)==0 && fill(7)==0 && g_open);
 policy_rc=-ENOMEM;
 tosya_netlink_clear_rules();
 same(3,1,2);
 policy_rc=0;
 assert(begin(7,1,1,1)==0 && fill(7)==0 && g_open);
 tosya_netlink_clear_rules();
 same(4,0,0);
 /* Clearing an already-empty ruleset is a no-op that still discards open staging. */
 assert(begin(7,1,0,0)==0 && g_open);
 tosya_netlink_clear_rules();
 same(4,0,0);
 assert(!g_apply_lock && allocations==frees);
 puts("PASS v12 production stream handlers, fault rollback, counts, timeout, ownership, ABI, flags, APK");
}
'''
file = out / "probe.c"
file.write_text(shim + status + handlers + main, newline="\n")
subprocess.run([os.environ.get("CC","cc"),"-std=c11","-Wall","-Wextra","-I"+str(root/"src/include"),str(file),"-o",str(out/"probe")],check=True)
subprocess.run([str(out/"probe")],check=True,timeout=15)

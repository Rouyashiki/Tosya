// SPDX-License-Identifier: GPL-2.0
/* Generic Netlink v12. RULES candidates are private until END succeeds. */
#include "tosya.h"
#include "auth.h"
#include <linux/kernel.h>
#include <linux/jiffies.h>
#include <linux/mutex.h>
#include <linux/module.h>
#include <linux/slab.h>
#include <linux/version.h>
#include <linux/string.h>
#include <linux/workqueue.h>
#include <net/genetlink.h>
#include "kaux.h"

static DEFINE_MUTEX(g_apply_lock);
static bool g_open;
static u32 g_owner, g_kind, g_offered, g_failed, g_section;
static unsigned long g_deadline;
static struct kaux_rule_counts g_expected, g_received;
static u32 *g_policy;
struct kaux_dict_entry {
	u8 *bytes;
	u16 len;
	u16 flags;
};
static struct kaux_dict_entry *g_names;
static u32 g_names_len;
static struct genl_family kaux_family;

static int kaux_version(struct genl_info *info)
{
	return info->genlhdr->version == KAUX_FAMILY_VERSION ? 0 :
							       -EPROTONOSUPPORT;
}

static void kaux_free_names(void)
{
	u32 i;
	if (g_names)
		for (i = 0; i < g_names_len; i++)
			kvfree(g_names[i].bytes);
	kvfree(g_names);
	g_names = NULL;
	g_names_len = 0;
}

/* Caller holds g_apply_lock. Active rules are never owned by this stream. */
static void kaux_discard(void)
{
	kaux_free_names();
	kvfree(g_policy);
	g_policy = NULL;
	if (g_kind == KAUX_KIND_RULES)
		tosya_dir_names_reset();
	g_open = false;
	memset(&g_received, 0, sizeof(g_received));
}

static void kaux_expiry(struct work_struct *work);
static DECLARE_DELAYED_WORK(g_expiry_work, kaux_expiry);

static bool kaux_expired(void)
{
	if (!g_open || time_before(jiffies, g_deadline))
		return false;
	if (g_kind == KAUX_KIND_RULES)
		tosya_status_rules_error(-ETIMEDOUT, KAUX_RULE_STAGE_RECEIVE);
	kaux_discard();
	return true;
}

static void kaux_expiry(struct work_struct *work)
{
	(void)work;
	mutex_lock(&g_apply_lock);
	kaux_expired();
	mutex_unlock(&g_apply_lock);
}

static void kaux_arm(void)
{
	g_deadline = jiffies + 5 * HZ;
	mod_delayed_work(system_wq, &g_expiry_work, 5 * HZ);
}

static int kaux_begin(struct sk_buff *skb, struct genl_info *info)
{
	u32 kind;
	int rc = kaux_version(info);
	struct kaux_rule_counts counts = {};
	(void)skb;
	if (rc)
		return rc;
	rc = tosya_auth_admit_caller(false);
	if (rc)
		return rc;
	if (!info->attrs[KAUX_ATTR_KIND] ||
	    nla_len(info->attrs[KAUX_ATTR_KIND]) != sizeof(u32))
		return -EINVAL;
	kind = nla_get_u32(info->attrs[KAUX_ATTR_KIND]);
	if (kind > KAUX_KIND_MAX)
		return -EINVAL;
	mutex_lock(&g_apply_lock);
	kaux_expired();
	if (g_open) {
		rc = -EBUSY;
		goto out;
	}
	kaux_discard();
	g_kind = kind;
	g_owner = info->snd_portid;
	g_section = 0;
	g_offered = g_failed = 0;
	if (kind == KAUX_KIND_RULES) {
		tosya_status_rules_begin();
		if (!info->attrs[KAUX_ATTR_COUNTS] ||
		    nla_len(info->attrs[KAUX_ATTR_COUNTS]) != sizeof(counts)) {
			rc = -EINVAL;
			goto fail;
		}
		memcpy(&counts, nla_data(info->attrs[KAUX_ATTR_COUNTS]),
		       sizeof(counts));
		if (counts.uid_pairs > KAUX_MAX_UID_PAIRS ||
		    counts.names > KAUX_MAX_NAMES ||
		    counts.package_pairs > KAUX_MAX_PACKAGE_PAIRS) {
			rc = -E2BIG;
			goto fail;
		}
		if (counts.package_pairs && !counts.names) {
			rc = -EINVAL;
			goto fail;
		}
		g_expected = counts;
		if (counts.uid_pairs) {
			g_policy = kvcalloc(counts.uid_pairs,
					    sizeof(struct kaux_policy_rec),
					    GFP_KERNEL);
			if (!g_policy) {
				rc = -ENOMEM;
				goto fail;
			}
		}
		if (counts.names) {
			g_names = kvcalloc(counts.names, sizeof(*g_names),
					   GFP_KERNEL);
			if (!g_names) {
				rc = -ENOMEM;
				goto fail;
			}
		}
	} else if (info->attrs[KAUX_ATTR_COUNTS]) {
		rc = -EINVAL;
		goto fail;
	}
	g_open = true;
	kaux_arm();
	goto out;
fail:
	if (kind == KAUX_KIND_RULES)
		tosya_status_rules_error(rc, KAUX_RULE_STAGE_RECEIVE);
	kaux_discard();
out:
	mutex_unlock(&g_apply_lock);
	return rc;
}

static bool kaux_caller_valid(u32 caller)
{
	u32 app = caller % 100000u;
	return caller == 0 ||
	       (app >= TOSYA_APP_MIN && app < TOSYA_APP_MIN + TOSYA_APP_SPAN);
}

static int kaux_batch_rules(u32 section, u32 count, const u8 *buf, u32 len)
{
	u32 i, off = 0;
	if (section > KAUX_SECTION_RELATIONS || section < g_section)
		return -EINVAL;
	g_section = section;
	if (section == KAUX_SECTION_UIDS) {
		if (count > g_expected.uid_pairs - g_received.uid_pairs ||
		    count > KAUX_BATCH_BYTES / sizeof(struct kaux_policy_rec) ||
		    len != count * sizeof(struct kaux_policy_rec))
			return -EINVAL;
		for (i = 0; i < count; i++) {
			struct kaux_policy_rec rec;
			memcpy(&rec, buf + i * sizeof(rec), sizeof(rec));
			if (!kaux_caller_valid(rec.caller))
				return -EINVAL;
		}
		if (len)
			memcpy(g_policy + 2u * g_received.uid_pairs, buf, len);
		g_received.uid_pairs += count;
		return 0;
	}
	if (g_received.uid_pairs != g_expected.uid_pairs)
		return -EINVAL;
	if (section == KAUX_SECTION_NAMES) {
		if (count > g_expected.names - g_received.names)
			return -EINVAL;
		for (i = 0; i < count; i++) {
			struct kaux_name_rec rec;
			struct kaux_dict_entry *entry;
			u32 pad;
			if (len - off < sizeof(rec))
				return -EINVAL;
			memcpy(&rec, buf + off, sizeof(rec));
			off += sizeof(rec);
			if (rec.name_id != g_received.names + 1u ||
			    !rec.name_len || rec.name_len > KAUX_MAX_NAME_LEN ||
			    (rec.flags & ~KAUX_NAME_F_VALID) != 0u)
				return -EINVAL;
			pad = ((u32)rec.name_len + 3u) & ~3u;
			if (pad > len - off ||
			    !tosya_package_name_ok(buf + off, rec.name_len))
				return -EINVAL;
			entry = &g_names[g_received.names];
			entry->bytes = kvmalloc(rec.name_len, GFP_KERNEL);
			if (!entry->bytes)
				return -ENOMEM;
			memcpy(entry->bytes, buf + off, rec.name_len);
			entry->len = rec.name_len;
			entry->flags = rec.flags;
			g_received.names++;
			g_names_len = g_received.names;
			off += pad;
		}
		return off == len ? 0 : -EINVAL;
	}
	if (g_received.names != g_expected.names ||
	    count > g_expected.package_pairs - g_received.package_pairs ||
	    count > KAUX_BATCH_BYTES / sizeof(struct kaux_name_pair) ||
	    len != count * sizeof(struct kaux_name_pair))
		return -EINVAL;
	for (i = 0; i < count; i++) {
		struct kaux_name_pair rec;
		const struct kaux_dict_entry *entry;
		int rc;
		memcpy(&rec, buf + i * sizeof(rec), sizeof(rec));
		if (!kaux_caller_valid(rec.caller) || rec.name_id == 0 ||
		    rec.name_id > g_received.names)
			return -EINVAL;
		entry = &g_names[rec.name_id - 1u];
		rc = tosya_dir_name_add_flags(rec.caller, entry->bytes,
					      entry->len, entry->flags);
		if (rc)
			return rc;
		g_received.package_pairs++;
	}
	return 0;
}

static int kaux_batch_apks(u32 count, const u8 *buf, u32 len)
{
	u32 i;
	if (count > KAUX_BATCH_BYTES / sizeof(struct kaux_apk_rec) ||
	    len != count * sizeof(struct kaux_apk_rec))
		return -EINVAL;
	/* Validate before applying any record from this batch. */
	for (i = 0; i < count; i++) {
		struct kaux_apk_rec rec;
		memcpy(&rec, buf + i * sizeof(rec), sizeof(rec));
		if (rec.op > KAUX_OP_MAX || rec.pad)
			return -EINVAL;
	}
	tosya_apk_stream_lock();
	for (i = 0; i < count; i++) {
		struct kaux_apk_rec rec;
		memcpy(&rec, buf + i * sizeof(rec), sizeof(rec));
		tosya_status_add_flags(KAUX_F_APKS_PENDING);
		if (tosya_apk_stream_locked(rec.op, rec.uid, rec.dev,
					    rec.ino) &&
		    g_failed != ~0u)
			g_failed++;
	}
	tosya_apk_stream_unlock();
	g_offered = count > ~0u - g_offered ? ~0u : g_offered + count;
	return 0;
}

static int kaux_batch_records(struct genl_info *info)
{
	const u8 *buf = NULL;
	u32 count, len = 0, section;
	if (!info->attrs[KAUX_ATTR_COUNT] ||
	    nla_len(info->attrs[KAUX_ATTR_COUNT]) != sizeof(u32))
		return -EINVAL;
	count = nla_get_u32(info->attrs[KAUX_ATTR_COUNT]);
	if (info->attrs[KAUX_ATTR_RECORDS]) {
		buf = nla_data(info->attrs[KAUX_ATTR_RECORDS]);
		len = nla_len(info->attrs[KAUX_ATTR_RECORDS]);
	}
	if (len > KAUX_BATCH_BYTES || (!buf && count))
		return -EINVAL;
	if (g_kind == KAUX_KIND_APKS)
		return info->attrs[KAUX_ATTR_SECTION] ?
			       -EINVAL :
			       kaux_batch_apks(count, buf, len);
	if (!info->attrs[KAUX_ATTR_SECTION] ||
	    nla_len(info->attrs[KAUX_ATTR_SECTION]) != sizeof(u32))
		return -EINVAL;
	section = nla_get_u32(info->attrs[KAUX_ATTR_SECTION]);
	return kaux_batch_rules(section, count, buf, len);
}

static int kaux_batch(struct sk_buff *skb, struct genl_info *info)
{
	int rc = kaux_version(info);
	(void)skb;
	if (rc)
		return rc;
	rc = tosya_auth_admit_caller(false);
	if (rc)
		return rc;
	mutex_lock(&g_apply_lock);
	if (g_owner != info->snd_portid || !g_open) {
		rc = -EPERM;
		goto out;
	}
	if (kaux_expired()) {
		rc = -ETIMEDOUT;
		goto out;
	}
	rc = kaux_batch_records(info);
	if (rc) {
		if (g_kind == KAUX_KIND_RULES)
			tosya_status_rules_error(rc, KAUX_RULE_STAGE_RECEIVE);
		kaux_discard();
	} else {
		kaux_arm();
	}
out:
	mutex_unlock(&g_apply_lock);
	return rc;
}

static int kaux_end(struct sk_buff *skb, struct genl_info *info)
{
	struct policy *policy = NULL;
	struct dir_transaction *dir = NULL;
	u32 package_names, package_pairs, uid_pairs, dir_pairs, index_bytes;
	int rc = kaux_version(info);
	(void)skb;
	if (rc)
		return rc;
	rc = tosya_auth_admit_caller(false);
	if (rc)
		return rc;
	mutex_lock(&g_apply_lock);
	if (!g_open || g_owner != info->snd_portid) {
		rc = -EPERM;
		goto out;
	}
	if (kaux_expired()) {
		rc = -ETIMEDOUT;
		goto out;
	}
	if (g_kind == KAUX_KIND_APKS) {
		u32 left = tosya_apk_stream_finish();
		tosya_status_set_apks(left, g_offered, g_failed);
		rc = g_failed ? -EIO : 0;
		goto discard;
	}
	if (memcmp(&g_received, &g_expected, sizeof(g_expected))) {
		rc = -EINVAL;
		tosya_status_rules_error(rc, KAUX_RULE_STAGE_VALIDATE);
		goto discard;
	}
	/* All package relations already resolved their names into staging. */
	kaux_free_names();
	rc = policy_prepare(g_policy, g_received.uid_pairs, &policy);
	if (rc) {
		tosya_status_rules_error(rc, KAUX_RULE_STAGE_POLICY);
		goto discard;
	}
	rc = tosya_dir_rules_prepare(g_policy, g_received.uid_pairs, &dir);
	if (rc) {
		policy_abort(policy);
		tosya_status_rules_error(rc, KAUX_RULE_STAGE_DIRECTORY);
		goto discard;
	}
	kvfree(g_policy);
	g_policy = NULL;
	tosya_dir_rules_counts(dir, &package_names, &package_pairs, &uid_pairs,
			       &dir_pairs, &index_bytes);
	/* Both candidates are complete. These operations allocate nothing and cannot fail. */
	policy_commit(policy);
	tosya_dir_rules_commit(dir);
	tosya_status_rules_commit(package_names, package_pairs, uid_pairs,
				  dir_pairs, index_bytes);
discard:
	kaux_discard();
out:
	mutex_unlock(&g_apply_lock);
	return rc;
}

static int kaux_refresh(struct sk_buff *skb, struct genl_info *info)
{
	int rc;

	(void)skb;
	if (kaux_version(info))
		return -EPROTONOSUPPORT;
	rc = tosya_auth_admit_caller(false);
	if (rc)
		return rc;
	mutex_lock(&g_apply_lock);
	tosya_dir_refresh();
	mutex_unlock(&g_apply_lock);
	return 0;
}

void tosya_netlink_clear_rules(void)
{
	struct policy *policy = NULL;
	struct dir_transaction *dir = NULL;
	struct kaux_status st;
	u32 package_names, package_pairs, uid_pairs, dir_pairs, index_bytes;

	mutex_lock(&g_apply_lock);
	tosya_status_get(&st);
	if (!st.uid_pairs && !st.package_names && !st.package_pairs &&
	    !st.dir_pairs) {
		kaux_discard();
		mutex_unlock(&g_apply_lock);
		return;
	}
	kaux_discard();
	tosya_dir_names_reset();
	if (policy_prepare(NULL, 0, &policy)) {
		mutex_unlock(&g_apply_lock);
		return;
	}
	if (tosya_dir_rules_prepare(NULL, 0, &dir)) {
		policy_abort(policy);
		mutex_unlock(&g_apply_lock);
		return;
	}
	tosya_dir_rules_counts(dir, &package_names, &package_pairs, &uid_pairs,
			       &dir_pairs, &index_bytes);
	policy_commit(policy);
	tosya_dir_rules_commit(dir);
	tosya_status_rules_commit(package_names, package_pairs, uid_pairs,
				  dir_pairs, index_bytes);
	mutex_unlock(&g_apply_lock);
	pr_warn("tosya: cleared active rules after Viola module integrity failure\n");
}

static int kaux_ping(struct sk_buff *skb, struct genl_info *info)
{
	int rc;

	(void)skb;
	if (kaux_version(info))
		return -EPROTONOSUPPORT;
	rc = tosya_auth_admit_caller(true);
	if (rc)
		return rc;

	pr_info("tosya: netlink ping\n");
	return 0;
}

static int kaux_viola(struct sk_buff *skb, struct genl_info *info)
{
	const void *manifest, *signature;
	size_t manifest_size, signature_size;

	(void)skb;
	if (kaux_version(info))
		return -EPROTONOSUPPORT;
	if (!info->attrs[KAUX_ATTR_VIOLA_MANIFEST] ||
	    !info->attrs[KAUX_ATTR_VIOLA_SIGNATURE])
		return -EINVAL;
	manifest = nla_data(info->attrs[KAUX_ATTR_VIOLA_MANIFEST]);
	manifest_size = (size_t)nla_len(info->attrs[KAUX_ATTR_VIOLA_MANIFEST]);
	signature = nla_data(info->attrs[KAUX_ATTR_VIOLA_SIGNATURE]);
	signature_size =
		(size_t)nla_len(info->attrs[KAUX_ATTR_VIOLA_SIGNATURE]);
	return tosya_auth_install_catalog(manifest, manifest_size, signature,
					  signature_size);
}

/*
 * How the module is doing, as one fixed structure (kaux.h): what it hooked, and
 * what it failed to. This is the only command that answers with data.
 */
static int kaux_status(struct sk_buff *skb, struct genl_info *info)
{
	struct kaux_status st;
	struct sk_buff *out;
	void *hdr;
	int rc;

	(void)skb;
	if (kaux_version(info))
		return -EPROTONOSUPPORT;
	rc = tosya_auth_admit_caller(true);
	if (rc)
		return rc;

	out = genlmsg_new(NLMSG_GOODSIZE, GFP_KERNEL);
	if (!out)
		return -ENOMEM;
	mutex_lock(&g_apply_lock);
	tosya_status_get(&st);
	mutex_unlock(&g_apply_lock);
	hdr = genlmsg_put_reply(out, info, &kaux_family, 0, KAUX_CMD_STATUS);
	if (hdr == NULL || nla_put(out, KAUX_ATTR_STATUS, sizeof(st), &st)) {
		nlmsg_free(out);
		return -EMSGSIZE;
	}
	genlmsg_end(out, hdr);
	return genlmsg_reply(out, info);
}

static const struct nla_policy kaux_policy[KAUX_ATTR_MAX + 1] = {
	[KAUX_ATTR_KIND] = { .type = NLA_U32 },
	[KAUX_ATTR_COUNTS] = { .type = NLA_BINARY },
	[KAUX_ATTR_SECTION] = { .type = NLA_BINARY },
	[KAUX_ATTR_COUNT] = { .type = NLA_U32 },
	[KAUX_ATTR_RECORDS] = { .type = NLA_BINARY, .len = KAUX_BATCH_BYTES },
	[KAUX_ATTR_STATUS] = { .type = NLA_REJECT },
	[KAUX_ATTR_VIOLA_MANIFEST] = { .type = NLA_BINARY, .len = 8192u },
	[KAUX_ATTR_VIOLA_SIGNATURE] = { .type = NLA_BINARY, .len = 4096u },
};

/*
 * Generic Netlink rejects length errors before doit. Let kaux_batch_records()
 * check both lengths after verifying the sender so a bad batch aborts its
 * owner's stream instead of leaving a partial update ready for END.
 */
static const struct nla_policy kaux_batch_attrs[KAUX_ATTR_MAX + 1] = {
	[KAUX_ATTR_KIND] = { .type = NLA_U32 },
	[KAUX_ATTR_COUNTS] = { .type = NLA_BINARY },
	[KAUX_ATTR_SECTION] = { .type = NLA_BINARY },
	[KAUX_ATTR_COUNT] = { .type = NLA_BINARY },
	[KAUX_ATTR_RECORDS] = { .type = NLA_BINARY },
	[KAUX_ATTR_STATUS] = { .type = NLA_REJECT },
	[KAUX_ATTR_VIOLA_MANIFEST] = { .type = NLA_REJECT },
	[KAUX_ATTR_VIOLA_SIGNATURE] = { .type = NLA_REJECT },
};

static const struct genl_ops kaux_ops[] = {
	{ .cmd = KAUX_CMD_PING, .flags = GENL_ADMIN_PERM, .doit = kaux_ping },
	{ .cmd = KAUX_CMD_STATUS,
	  .flags = GENL_ADMIN_PERM,
	  .doit = kaux_status },
	{ .cmd = KAUX_CMD_REFRESH,
	  .flags = GENL_ADMIN_PERM,
	  .doit = kaux_refresh },
	{ .cmd = KAUX_CMD_BEGIN, .flags = GENL_ADMIN_PERM, .doit = kaux_begin },
	{ .cmd = KAUX_CMD_BATCH,
	  .flags = GENL_ADMIN_PERM,
	  .policy = kaux_batch_attrs,
	  .doit = kaux_batch },
	{ .cmd = KAUX_CMD_END, .flags = GENL_ADMIN_PERM, .doit = kaux_end },
	{ .cmd = KAUX_CMD_VIOLA, .flags = GENL_ADMIN_PERM, .doit = kaux_viola },
};

static struct genl_family kaux_family = {
	.name = KAUX_FAMILY_NAME,
	.version = KAUX_FAMILY_VERSION,
	.maxattr = KAUX_ATTR_MAX,
	.policy = kaux_policy,
#if LINUX_VERSION_CODE >= KERNEL_VERSION(6, 1, 0)
	.resv_start_op = KAUX_CMD_MAX + 1,
#endif
	.module = THIS_MODULE,
	.ops = kaux_ops,
	.n_ops = ARRAY_SIZE(kaux_ops),
};

int netlink_init(void)
{
	int rc;

	rc = genl_register_family(&kaux_family);

	if (rc)
		pr_err("tosya: cannot register the netlink family '%s' (%d); the tool will not find this module%s\n",
		       KAUX_FAMILY_NAME, rc,
		       rc == -EEXIST ?
			       " -- a previous copy of it may still be loaded" :
			       "");
	else
		pr_info("tosya: netlink family '%s' registered, version %u\n",
			KAUX_FAMILY_NAME, KAUX_FAMILY_VERSION);
	return rc;
}

void netlink_exit(void)
{
	genl_unregister_family(&kaux_family);
	cancel_delayed_work_sync(&g_expiry_work);
	mutex_lock(&g_apply_lock);
	kaux_discard();
	mutex_unlock(&g_apply_lock);
}

// SPDX-License-Identifier: GPL-2.0
/*
 * netlink.c - privileged Generic Netlink v10 BEGIN/BATCH/END streams (include/kaux.h).
 * One netlink port owns the stream until END or a five-second idle timeout.
 * Policy pairs and hidden names are staged and atomically replaced at END.
 * APK records apply incrementally and rebuild the cuckoo index at END.
 */

#include "tosya.h"
#include <linux/kernel.h>
#include <linux/jiffies.h>
#include <linux/mutex.h>
#include <linux/module.h>
#include <linux/slab.h>
#include <linux/version.h> /* LINUX_VERSION_CODE for the resv_start_op guard */
#include <linux/string.h>
#include <net/genetlink.h>

#include "kaux.h"

/* The policy is collected for the length of a stream and applied at END. */
#define KAUX_POLICY_BYTES (4u * 1024u * 1024u)

/* The stream in progress: its kind, whether one is open, and the policy so far. */
static DEFINE_MUTEX(g_stream_lock);
/* Serializes sleepable END apply/refresh work outside g_stream_lock. */
static DEFINE_MUTEX(g_apply_lock);
static bool g_open; /* a BEGIN without its END yet */
static u32 g_owner;
static unsigned long g_deadline;
static u32 g_kind;
static u32 *g_policy; /* the pairs collected for the stream in progress */
static u32 g_policy_words;
static u32 g_policy_cap;
static u32 g_offered; /* records this stream carried, for the status reply */
static u32 g_failed; /* of those, how many did not land */

/* Defined with its ops below; the status reply names it. */
static struct genl_family kaux_family;

static int kaux_version(struct genl_info *info)
{
	return info->genlhdr->version == KAUX_FAMILY_VERSION ? 0 :
							       -EPROTONOSUPPORT;
}

static int kaux_begin(struct sk_buff *skb, struct genl_info *info)
{
	u32 kind;
	int rc;

	(void)skb;
	rc = kaux_version(info);
	if (rc)
		return rc;
	if (!info->attrs[KAUX_ATTR_KIND] ||
	    nla_len(info->attrs[KAUX_ATTR_KIND]) != sizeof(u32))
		return -EINVAL;
	kind = nla_get_u32(info->attrs[KAUX_ATTR_KIND]);
	if (kind > KAUX_KIND_MAX)
		return -EINVAL;

	mutex_lock(&g_apply_lock);
	mutex_lock(&g_stream_lock);
	if (g_open && time_before(jiffies, g_deadline)) {
		mutex_unlock(&g_stream_lock);
		mutex_unlock(&g_apply_lock);
		return -EBUSY;
	}
	g_owner = info->snd_portid;
	g_deadline = jiffies + 5 * HZ;
	g_open = true;
	g_kind = kind;
	g_offered = 0;
	g_failed = 0;
	g_policy_words = 0;
	/*
	 * A names stream replaces the whole set, so one that was left half-built leaves nothing. Any
	 * other stream leaves the published set -- and the records behind it -- alone: a policy that
	 * arrives next re-lays that set out rather than waiting for names that may not come.
	 */
	if (kind == KAUX_KIND_NAMES)
		tosya_dir_names_reset();
	mutex_unlock(&g_stream_lock);
	mutex_unlock(&g_apply_lock);
	return 0;
}

/* The apk side: fixed-size 24-byte records applied incrementally. */
static int kaux_batch_apks(u32 count, const u8 *buf, u32 len)
{
	u32 i, failed = 0;

	if (count > KAUX_BATCH_BYTES / sizeof(struct kaux_apk_rec) ||
	    len != count * sizeof(struct kaux_apk_rec))
		return -EINVAL;

	tosya_apk_stream_lock();
	for (i = 0; i < count; i++) {
		struct kaux_apk_rec r;

		memcpy(&r, buf + (size_t)i * sizeof(r), sizeof(r));
		if (r.op > KAUX_OP_MAX || r.pad != 0u) {
			tosya_apk_stream_unlock();
			return -EINVAL;
		}
		/* A later record can abort the stream after this one took
		 * effect. Only an APK END refreshes the cached inode count. */
		if (i == 0)
			tosya_status_add_flags(KAUX_F_APKS_PENDING);
		if (tosya_apk_stream_locked(r.op, r.uid, r.dev, r.ino))
			failed++;
	}
	tosya_apk_stream_unlock();

	if (failed) {
		g_failed = (failed > ~0u - g_failed) ? ~0u : g_failed + failed;
		pr_warn("tosya: %u of %u record(s) in a batch did not land\n",
			failed, count);
	}
	return 0;
}

/*
 * The directory side: one record is one (caller, package) pair, and the set is
 * replaced at END, so nothing is published from a batch.
 */
static int kaux_batch_names(u32 count, const u8 *buf, u32 len)
{
	u32 i, off = 0, failed = 0;

	for (i = 0; i < count; i++) {
		struct kaux_name_rec r;
		u32 pad;

		if (len - off < sizeof(r))
			return -EINVAL;
		memcpy(&r, buf + off, sizeof(r));
		off += sizeof(r);
		if (r.name_len > len - off)
			return -EINVAL;
		pad = (r.name_len + 3u) & ~3u;
		if (pad > len - off)
			return -EINVAL;
		if (tosya_dir_name_add(r.caller, buf + off, r.name_len))
			failed++;
		off += pad;
	}
	if (off != len)
		return -EINVAL;

	if (failed) {
		g_failed = (failed > ~0u - g_failed) ? ~0u : g_failed + failed;
		pr_warn("tosya: %u of %u hidden name(s) did not land\n", failed,
			count);
	}
	return 0;
}

/* The policy side: collected, because a policy is replaced and not edited. */
static int kaux_batch_policy(u32 count, const u8 *buf, u32 len)
{
	u32 need;
	int rc = 0;

	if (count > KAUX_BATCH_BYTES / sizeof(struct kaux_policy_rec) ||
	    len != count * sizeof(struct kaux_policy_rec))
		return -EINVAL;

	mutex_lock(&g_stream_lock);
	/* Each policy record is two words (caller, target), matching g_policy layout. */
	need = g_policy_words + count * 2u;
	if (need > KAUX_POLICY_BYTES / sizeof(u32)) {
		rc = -E2BIG;
		goto out;
	}
	if (need > g_policy_cap) {
		u32 cap = g_policy_cap * 2u;
		u32 *grown;

		if (cap < 4096u)
			cap = 4096u;
		while (cap < need)
			cap *= 2u;
		grown = kvcalloc(cap, sizeof(*grown), GFP_KERNEL);
		if (grown == NULL) {
			rc = -ENOMEM;
			goto out;
		}
		if (g_policy_words)
			memcpy(grown, g_policy,
			       g_policy_words * sizeof(*grown));
		kvfree(g_policy);
		g_policy = grown;
		g_policy_cap = cap;
	}

	if (count) {
		memcpy(g_policy + g_policy_words, buf, len);
		g_policy_words += count * 2u;
	}

out:
	mutex_unlock(&g_stream_lock);
	return rc;
}

/* g_apply_lock keeps the owner, kind and stream counters stable through dispatch. */
static int kaux_batch_records(struct genl_info *info, u32 kind)
{
	const u8 *buf = NULL;
	u32 count, len = 0;

	if (!info->attrs[KAUX_ATTR_COUNT] ||
	    nla_len(info->attrs[KAUX_ATTR_COUNT]) != sizeof(u32))
		return -EINVAL;
	count = nla_get_u32(info->attrs[KAUX_ATTR_COUNT]);
	if (info->attrs[KAUX_ATTR_RECORDS]) {
		buf = nla_data(info->attrs[KAUX_ATTR_RECORDS]);
		len = nla_len(info->attrs[KAUX_ATTR_RECORDS]);
		if (len > KAUX_BATCH_BYTES) {
			pr_warn("tosya: a netlink payload of %u byte(s) was refused (cap %u)\n",
				len, KAUX_BATCH_BYTES);
			return -EINVAL;
		}
	}

	g_offered = (count > ~0u - g_offered) ? ~0u : g_offered + count;
	if (count == 0u)
		return len == 0u ? 0 : -EINVAL;
	if (buf == NULL || len == 0u)
		return -EINVAL;

	switch (kind) {
	case KAUX_KIND_POLICY:
		return kaux_batch_policy(count, buf, len);
	case KAUX_KIND_APKS:
		return kaux_batch_apks(count, buf, len);
	case KAUX_KIND_NAMES:
		return kaux_batch_names(count, buf, len);
	default:
		return -EINVAL;
	}
}

static int kaux_batch(struct sk_buff *skb, struct genl_info *info)
{
	u32 kind;
	int rc;

	(void)skb;
	rc = kaux_version(info);
	if (rc)
		return rc;

	mutex_lock(&g_apply_lock);
	mutex_lock(&g_stream_lock);
	if (!g_open || g_owner != info->snd_portid) {
		mutex_unlock(&g_stream_lock);
		mutex_unlock(&g_apply_lock);
		return -EPERM;
	}
	g_deadline = jiffies + 5 * HZ;
	kind = g_kind;
	mutex_unlock(&g_stream_lock);

	rc = kaux_batch_records(info, kind);
	if (rc) {
		mutex_lock(&g_stream_lock);
		g_open = false;
		mutex_unlock(&g_stream_lock);
	}
	mutex_unlock(&g_apply_lock);
	return rc;
}

/* One owner through END. BEGIN cannot overwrite the policy buffer during apply. */
static int kaux_end(struct sk_buff *skb, struct genl_info *info)
{
	u32 kind, words, offered, failed, end_flags = 0;
	int rc;

	(void)skb;
	rc = kaux_version(info);
	if (rc)
		return rc;
	if (info->attrs[KAUX_ATTR_FLAGS]) {
		if (nla_len(info->attrs[KAUX_ATTR_FLAGS]) != sizeof(u32))
			return -EINVAL;
		end_flags = nla_get_u32(info->attrs[KAUX_ATTR_FLAGS]);
		if (end_flags & ~KAUX_END_F_DEFER_DIR)
			return -EINVAL;
	}

	mutex_lock(&g_apply_lock);
	mutex_lock(&g_stream_lock);
	if (!g_open || g_owner != info->snd_portid) {
		mutex_unlock(&g_stream_lock);
		mutex_unlock(&g_apply_lock);
		return -EPERM;
	}
	kind = g_kind;
	words = g_policy_words;
	offered = g_offered;
	failed = g_failed;
	g_open = false;
	g_kind = 0;
	g_offered = 0;
	mutex_unlock(&g_stream_lock);

	if (kind == KAUX_KIND_POLICY) {
		int prc = policy_apply(g_policy, words / 2u);

		if (prc != 0) {
			rc = prc;
			tosya_status_note(prc);
		} else {
			tosya_status_inc_policy_updates();
			/* The directory half derives the uid names from the same pairs. */
			tosya_dir_uid_pairs(g_policy, words);
			/*
			 * Re-lay the published names immediately unless the caller explicitly
			 * deferred it because a KAUX_KIND_NAMES stream follows right behind.
			 */
			if ((end_flags & KAUX_END_F_DEFER_DIR) == 0u) {
				int nrc = tosya_dir_names_reapply();

				if (nrc != 0) {
					rc = nrc;
					tosya_status_note(nrc);
				}
			}
		}
	} else if (kind == KAUX_KIND_APKS) {
		u32 left = tosya_apk_stream_finish();

		pr_info("tosya: apk stream: %u record(s), %u in the table, %u refused\n",
			offered, left, failed);
		tosya_status_set_apks(left, offered, failed);
		if (failed)
			rc = -EIO;
	} else if (kind == KAUX_KIND_NAMES) {
		int nrc = tosya_dir_names_apply();

		tosya_status_set_hidden_failed(failed);
		if (nrc != 0) {
			rc = nrc;
			tosya_status_note(nrc);
		} else {
			tosya_status_inc_names_updates();
			tosya_status_set_hidden(tosya_dir_name_count(),
						tosya_dir_guard_count());
			pr_info("tosya: hidden-name stream: %u record(s), %u name(s), %u refused\n",
				offered, tosya_dir_name_count(), failed);
			if (failed)
				rc = -EIO;
		}
	}
	mutex_unlock(&g_apply_lock);
	return rc;
}

/* A user was added or removed: resolve the protected parents again. */
static int kaux_refresh(struct sk_buff *skb, struct genl_info *info)
{
	(void)skb;
	if (kaux_version(info))
		return -EPROTONOSUPPORT;
	mutex_lock(&g_apply_lock);
	tosya_dir_refresh();
	mutex_unlock(&g_apply_lock);
	return 0;
}

static int kaux_ping(struct sk_buff *skb, struct genl_info *info)
{
	(void)skb;
	if (kaux_version(info))
		return -EPROTONOSUPPORT;

	pr_info("tosya: netlink ping\n");
	return 0;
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

	(void)skb;
	if (kaux_version(info))
		return -EPROTONOSUPPORT;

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
	[KAUX_ATTR_FLAGS] = { .type = NLA_U32 },
	[KAUX_ATTR_COUNT] = { .type = NLA_U32 },
	[KAUX_ATTR_RECORDS] = { .type = NLA_BINARY, .len = KAUX_BATCH_BYTES },
	[KAUX_ATTR_STATUS] = { .type = NLA_REJECT },
};

/*
 * Generic Netlink rejects length errors before doit. Let kaux_batch_records()
 * check both lengths after verifying the sender so a bad batch aborts its
 * owner's stream instead of leaving a partial update ready for END.
 */
static const struct nla_policy kaux_batch_attrs[KAUX_ATTR_MAX + 1] = {
	[KAUX_ATTR_KIND] = { .type = NLA_U32 },
	[KAUX_ATTR_FLAGS] = { .type = NLA_U32 },
	[KAUX_ATTR_COUNT] = { .type = NLA_BINARY },
	[KAUX_ATTR_RECORDS] = { .type = NLA_BINARY },
	[KAUX_ATTR_STATUS] = { .type = NLA_REJECT },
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
	kvfree(g_policy);
	g_policy = NULL;
	g_policy_cap = 0;
	g_policy_words = 0;
}

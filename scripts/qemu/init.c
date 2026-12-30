/*
 * What this VM runs: bring up proc and sys, load the module, then drive it the way the userspace half
 * does -- name the files of a directory to the kernel as the apks of an app, let their inodes be
 * made again so the module meets them, ask what it counted, drop them, and finally do the same thing
 * from eight threads at once. A tmpfs in the initramfs is a real filesystem, so the two hooks the
 * module installs are exercised on real inodes here.
 */
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <grp.h>
#include <pthread.h>
#include <stdatomic.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include <sys/stat.h>
#include <sys/sysmacros.h>
#include <sys/statfs.h>
#include <sys/syscall.h>
#include <sys/types.h>
#include <unistd.h>
#include <dirent.h>
#include <linux/genetlink.h>
#include <linux/netlink.h>
#include <sys/inotify.h>
#include <sys/mount.h>
#include <sys/reboot.h>
#include <sys/socket.h>
#include <sys/wait.h>
#include "../../src/include/kaux.h"

#ifndef __NR_openat2
#define __NR_openat2 437
#endif
#ifndef RESOLVE_CACHED
#define RESOLVE_CACHED 0x20ULL
#endif

struct tosya_open_how {
	uint64_t flags;
	uint64_t mode;
	uint64_t resolve;
};

static int probe_openat2_cached(const char *path, int *err_out)
{
	struct tosya_open_how how = {
		.flags = O_PATH | O_CLOEXEC,
		.mode = 0,
		.resolve = RESOLVE_CACHED,
	};
	long fd;

	errno = 0;
	fd = syscall(__NR_openat2, AT_FDCWD, path, &how, sizeof(how));
	*err_out = errno;
	if (fd >= 0)
		close((int)fd);
	return fd >= 0 ? 0 : -1;
}

#define NFILES 64
#define NTHREADS 8
#define NROUNDS 400

static int g_fd = -1;
static int g_family = -1;

struct nl_attr_spec {
	unsigned short type;
	const void *data;
	int len;
};

static int send_cmd_attrs(int cmd, unsigned short flags,
			  const struct nl_attr_spec *attrs, int nattrs)
{
	/* Allow a record batch just over the limit for the rejection check. */
	char buf[KAUX_BATCH_BYTES + 64];
	struct nlmsghdr *nlh = (void *)buf;
	struct genlmsghdr *gh;
	int total = NLMSG_HDRLEN + GENL_HDRLEN;

	memset(buf, 0, sizeof(buf));
	nlh->nlmsg_type = g_family;
	nlh->nlmsg_flags = flags;
	nlh->nlmsg_seq = 1;
	gh = (void *)NLMSG_DATA(nlh);
	gh->cmd = cmd;
	gh->version = KAUX_FAMILY_VERSION;
	for (int i = 0; i < nattrs; i++) {
		struct nlattr *a = (void *)(buf + total);

		if (attrs[i].len < 0 ||
		    attrs[i].len > (int)sizeof(buf) - total - NLA_HDRLEN)
			return -1;
		a->nla_type = attrs[i].type;
		a->nla_len = NLA_HDRLEN + attrs[i].len;
		if (attrs[i].data != NULL && attrs[i].len > 0)
			memcpy((char *)a + NLA_HDRLEN, attrs[i].data,
			       (size_t)attrs[i].len);
		total += NLA_ALIGN(a->nla_len);
	}
	nlh->nlmsg_len = total;
	return send(g_fd, buf, total, 0);
}

static int send_begin_cmd(unsigned int kind)
{
	struct nl_attr_spec a = { KAUX_ATTR_KIND, &kind, (int)sizeof(kind) };

	return send_cmd_attrs(KAUX_CMD_BEGIN, NLM_F_REQUEST | NLM_F_ACK, &a, 1);
}

static int send_batch_cmd(unsigned int count, const void *records, int len)
{
	struct nl_attr_spec a[2] = {
		{ KAUX_ATTR_COUNT, &count, (int)sizeof(count) },
		{ KAUX_ATTR_RECORDS, records, len },
	};

	return send_cmd_attrs(KAUX_CMD_BATCH, NLM_F_REQUEST | NLM_F_ACK, a,
			      len > 0 ? 2 : 1);
}

static int send_rules_begin(const struct kaux_rule_counts *counts)
{
	const unsigned int kind = KAUX_KIND_RULES;
	const struct nl_attr_spec a[] = {
		{ KAUX_ATTR_KIND, &kind, sizeof(kind) },
		{ KAUX_ATTR_COUNTS, counts, sizeof(*counts) },
	};

	return send_cmd_attrs(KAUX_CMD_BEGIN, NLM_F_REQUEST | NLM_F_ACK, a, 2);
}

static int send_rules_batch(unsigned int section, unsigned int count,
			    const void *records, int len)
{
	const struct nl_attr_spec a[] = {
		{ KAUX_ATTR_SECTION, &section, sizeof(section) },
		{ KAUX_ATTR_COUNT, &count, sizeof(count) },
		{ KAUX_ATTR_RECORDS, records, len },
	};

	return send_cmd_attrs(KAUX_CMD_BATCH, NLM_F_REQUEST | NLM_F_ACK, a, 3);
}

static int send_end_cmd(void)
{
	return send_cmd_attrs(KAUX_CMD_END, NLM_F_REQUEST | NLM_F_ACK, NULL, 0);
}

// One reply, read once: this test asks and looks, it does not pipeline.
static int recv_into(char *buf, int size)
{
	return recv(g_fd, buf, size, 0);
}

static int status_read(struct kaux_status *st)
{
	char buf[8192];
	int n;

	if (send_cmd_attrs(KAUX_CMD_STATUS, NLM_F_REQUEST, NULL, 0) < 0)
		return -1;
	n = recv_into(buf, sizeof(buf));
	if (n < (int)(NLMSG_HDRLEN + GENL_HDRLEN))
		return -1;
	struct nlmsghdr *nlh = (void *)buf;
	if (nlh->nlmsg_type == NLMSG_ERROR ||
	    nlh->nlmsg_len < NLMSG_HDRLEN + GENL_HDRLEN)
		return -1;
	int msg_len = (int)nlh->nlmsg_len < n ? (int)nlh->nlmsg_len : n;
	struct genlmsghdr *gh = (void *)NLMSG_DATA(nlh);
	int left = msg_len - NLMSG_HDRLEN - GENL_HDRLEN;
	struct nlattr *a = (void *)((char *)gh + GENL_HDRLEN);
	for (; left >= NLA_HDRLEN && a->nla_len >= NLA_HDRLEN &&
	       a->nla_len <= left;
	     left -= NLA_ALIGN(a->nla_len),
	     a = (void *)((char *)a + NLA_ALIGN(a->nla_len))) {
		if ((a->nla_type & NLA_TYPE_MASK) == KAUX_ATTR_STATUS &&
		    a->nla_len >= NLA_HDRLEN + sizeof(*st)) {
			memcpy(st, (char *)a + NLA_HDRLEN, sizeof(*st));
			if (st->magic != KAUX_STATUS_MAGIC ||
			    st->size != sizeof(*st) ||
			    st->version != KAUX_FAMILY_VERSION)
				return -1;
			return 0;
		}
	}
	return -1;
}

static int read_ack(int sent)
{
	struct {
		struct nlmsghdr hdr;
		struct nlmsgerr err;
	} reply;

	/* An error ACK can also echo the request after this fixed header. */
	if (sent < 0 ||
	    recv_into((char *)&reply, sizeof(reply)) < (int)sizeof(reply) ||
	    reply.hdr.nlmsg_type != NLMSG_ERROR)
		return -EPROTO;
	return reply.err.error;
}

/* Exercise Generic Netlink attribute parsing before the module's doit handler. */
static int check_batch_abort(int oversized)
{
	static const unsigned char large[KAUX_BATCH_BYTES + 1];
	const struct kaux_policy_rec pair = { 10123u, 10124u };
	const uint32_t count = 1, section = KAUX_SECTION_UIDS;
	const struct kaux_rule_counts counts = { .uid_pairs = 2 };
	const struct nl_attr_spec short_count[] = {
		{ KAUX_ATTR_SECTION, &section, sizeof(section) },
		{ KAUX_ATTR_COUNT, &count, sizeof(count) - 1 },
		{ KAUX_ATTR_RECORDS, &pair, sizeof(pair) },
	};
	struct kaux_status before, after;
	int batch_rc, end_rc;

	if (status_read(&before) || read_ack(send_rules_begin(&counts)) ||
	    read_ack(send_rules_batch(KAUX_SECTION_UIDS, 1, &pair,
				      sizeof(pair))))
		return -1;

	if (oversized)
		batch_rc = read_ack(send_rules_batch(KAUX_SECTION_UIDS, 1,
						     large, sizeof(large)));
	else
		batch_rc = read_ack(send_cmd_attrs(KAUX_CMD_BATCH,
						   NLM_F_REQUEST | NLM_F_ACK,
						   short_count, 3));
	end_rc = read_ack(send_end_cmd());
	if (status_read(&after))
		return -1;
	printf("init: %s BATCH=%d END=%d policy_updates=%u->%u\n",
	       oversized ? "oversized RECORDS" : "short COUNT", batch_rc,
	       end_rc, before.policy_updates, after.policy_updates);
	return batch_rc != -EINVAL || end_rc != -EPERM ||
	       before.policy_updates != after.policy_updates;
}

/* Test helpers retain both halves and send a complete v11 RULES snapshot. */
static unsigned int *rule_uids;
static unsigned int rule_uid_count;
static char **rule_names;
static unsigned int *rule_callers;
static unsigned int rule_name_count;

static int push_rule_snapshot_flags(const unsigned int *uids,
				    unsigned int nuids,
				    const char *const *names,
				    const unsigned int *callers,
				    const uint16_t *name_flags, unsigned int n)
{
	const char **dict = calloc(n ? n : 1u, sizeof(*dict));
	uint16_t *dict_flags = calloc(n ? n : 1u, sizeof(*dict_flags));
	struct kaux_name_pair *relations =
		calloc(n ? n : 1u, sizeof(*relations));
	struct kaux_rule_counts counts = { .uid_pairs = nuids,
					   .package_pairs = n };
	unsigned int at, ndict = 0;
	int rc = -ENOMEM;

	if (!dict || !dict_flags || !relations)
		goto out;
	for (unsigned int i = 0; i < n; i++) {
		const uint16_t f = name_flags ? name_flags[i] : 0u;
		unsigned int j;
		for (j = 0; j < ndict; j++)
			if (strcmp(dict[j], names[i]) == 0)
				break;
		if (j == ndict) {
			dict[ndict] = names[i];
			dict_flags[ndict] = f;
			ndict++;
		} else {
			dict_flags[j] |= f;
		}
		relations[i].caller = callers[i];
		relations[i].name_id = j + 1u;
	}
	counts.names = ndict;
	rc = read_ack(send_rules_begin(&counts));
	if (rc)
		goto out;
	for (at = 0; at < nuids;) {
		const unsigned int chunk = nuids - at > 1000u ? 1000u :
								nuids - at;
		rc = read_ack(send_rules_batch(
			KAUX_SECTION_UIDS, chunk, uids + 2u * at,
			chunk * sizeof(struct kaux_policy_rec)));
		if (rc)
			goto out;
		at += chunk;
	}
	for (at = 0; at < ndict;) {
		char blob[8192];
		unsigned int used = 0, count = 0;
		while (at < ndict) {
			const unsigned int len = (unsigned int)strlen(dict[at]);
			const unsigned int padded = (len + 3u) & ~3u;
			const struct kaux_name_rec rec = { at + 1u,
							   (uint16_t)len,
							   dict_flags[at] };
			if (len == 0 || len > KAUX_MAX_NAME_LEN) {
				rc = -EINVAL;
				goto out;
			}
			if (used + sizeof(rec) + padded > sizeof(blob))
				break;
			memcpy(blob + used, &rec, sizeof(rec));
			used += sizeof(rec);
			memcpy(blob + used, dict[at], len);
			memset(blob + used + len, 0, padded - len);
			used += padded;
			count++;
			at++;
		}
		rc = read_ack(send_rules_batch(KAUX_SECTION_NAMES, count, blob,
					       used));
		if (rc)
			goto out;
	}
	for (at = 0; at < n;) {
		const unsigned int chunk = n - at > 1000u ? 1000u : n - at;
		rc = read_ack(send_rules_batch(KAUX_SECTION_RELATIONS, chunk,
					       relations + at,
					       chunk * sizeof(*relations)));
		if (rc)
			goto out;
		at += chunk;
	}
	rc = read_ack(send_end_cmd());
out:
	free(relations);
	free(dict_flags);
	free(dict);
	return rc;
}

static int push_rule_snapshot(const unsigned int *uids, unsigned int nuids,
			      const char *const *names,
			      const unsigned int *callers, unsigned int n)
{
	return push_rule_snapshot_flags(uids, nuids, names, callers, NULL, n);
}

static int check_rules_roundtrip(void)
{
	const unsigned int uids[] = { 10123u, 10124u };
	const unsigned int callers[] = { 10123u };
	const char *names[] = { "com.tosya.test" };
	const struct kaux_rule_counts incomplete = { 2u, 1u, 1u };
	const unsigned int kind = KAUX_KIND_RULES;
	const struct nl_attr_spec malformed[] = {
		{ KAUX_ATTR_KIND, &kind, sizeof(kind) },
		{ KAUX_ATTR_COUNTS, &incomplete, sizeof(incomplete) - 1 },
	};
	struct kaux_status before, active, after;
	int rc;

	if (status_read(&before) ||
	    push_rule_snapshot(uids, 1u, names, callers, 1u) ||
	    status_read(&active))
		return -1;
	if (active.rules_generation != before.rules_generation + 1u ||
	    active.policy_updates != before.policy_updates + 1u ||
	    active.names_updates != before.names_updates + 1u ||
	    active.rules_errno || active.package_names != 1u ||
	    active.package_pairs != 1u || active.uid_pairs != 1u ||
	    active.dir_pairs != 2u)
		return -1;
	if (read_ack(send_rules_begin(&incomplete)) ||
	    read_ack(send_rules_batch(KAUX_SECTION_UIDS, 1u, uids,
				      sizeof(uids))))
		return -1;
	rc = read_ack(send_end_cmd());
	if (rc != -EINVAL || status_read(&after) ||
	    after.rules_generation != active.rules_generation ||
	    after.policy_updates != active.policy_updates ||
	    after.names_updates != active.names_updates ||
	    after.hidden_names != active.hidden_names ||
	    after.package_pairs != active.package_pairs ||
	    after.uid_pairs != active.uid_pairs ||
	    after.dir_pairs != active.dir_pairs ||
	    after.rules_errno != -EINVAL ||
	    after.rules_stage != KAUX_RULE_STAGE_VALIDATE)
		return -1;
	rc = read_ack(send_cmd_attrs(KAUX_CMD_BEGIN, NLM_F_REQUEST | NLM_F_ACK,
				     malformed, 2));
	if (rc != -EINVAL || status_read(&after) ||
	    after.rules_generation != active.rules_generation ||
	    after.policy_updates != active.policy_updates ||
	    after.names_updates != active.names_updates ||
	    after.rules_errno != -EINVAL)
		return -1;
	if (push_rule_snapshot(NULL, 0u, NULL, NULL, 0u) ||
	    status_read(&after) || after.rules_errno ||
	    after.rules_generation != active.rules_generation + 1u ||
	    after.package_pairs || after.uid_pairs || after.dir_pairs)
		return -1;
	printf("init: v11 RULES roundtrip, incomplete replacement and malformed counts PASS\n");
	return 0;
}

static int check_rules_report_scale(void)
{
	const unsigned int users[] = { 0u, 10u, 999u };
	const struct kaux_rule_counts incomplete = { 24786u, 85u, 8363u };
	unsigned int *uids = calloc(24786u * 2u, sizeof(*uids));
	unsigned int *callers = calloc(8363u, sizeof(*callers));
	const char **names = calloc(8363u, sizeof(*names));
	char dictionary[85][32];
	struct kaux_status before, active, after;
	unsigned int nuid = 0, npackages = 0;
	int rc = -ENOMEM;

	if (!uids || !callers || !names)
		goto out;
	/* Real parent inodes make the kernel build and retire every parent index. */
	if ((mkdir("/data", 0755) && errno != EEXIST) ||
	    (mkdir("/data/user", 0755) && errno != EEXIST) ||
	    (mkdir("/data/user_de", 0755) && errno != EEXIST)) {
		rc = -errno;
		goto out;
	}
	for (unsigned int u = 0; u < 3u; u++) {
		char path[64];
		snprintf(path, sizeof(path), "/data/user/%u", users[u]);
		if (mkdir(path, 0755) && errno != EEXIST) {
			rc = -errno;
			goto out;
		}
		snprintf(path, sizeof(path), "/data/user_de/%u", users[u]);
		if (mkdir(path, 0755) && errno != EEXIST) {
			rc = -errno;
			goto out;
		}
	}
	/* Create a numeric non-directory entry to confirm refresh and RULES skip it. */
	{
		int bad_fd = open("/data/user/9999", O_CREAT | O_WRONLY, 0644);
		if (bad_fd < 0 && errno != EEXIST) {
			rc = -errno;
			goto out;
		}
		if (bad_fd >= 0)
			close(bad_fd);
	}
	for (unsigned int j = 0; j < 84u; j++)
		snprintf(dictionary[j], sizeof(dictionary[j]), "com.target.p%u",
			 j);
	snprintf(dictionary[84], sizeof(dictionary[84]), "com.target.system");
	for (unsigned int i = 0; i < 102u; i++) {
		/* Create a numeric non-directory entry to confirm refresh and RULES skip it. */
		{
			int bad_fd = open("/data/user/9999", O_CREAT | O_WRONLY,
					  0644);
			if (bad_fd < 0 && errno != EEXIST) {
				rc = -errno;
				goto out;
			}
			if (bad_fd >= 0)
				close(bad_fd);
		}
		for (unsigned int j = 0; j < 84u; j++) {
			if ((j + 84u - i % 24u) % 84u < 3u)
				continue;
			callers[npackages] = 10000u + i;
			names[npackages++] = dictionary[j];
			for (unsigned int u = 0; u < 3u; u++) {
				uids[2u * nuid] = 10000u + i;
				uids[2u * nuid + 1u] =
					users[u] * 100000u + 11000u + j;
				nuid++;
			}
		}
		if (i < 101u) {
			callers[npackages] = 10000u + i;
			names[npackages++] = dictionary[84];
		}
	}
	rc = -EINVAL;
	if (nuid != 24786u || npackages != 8363u || status_read(&before))
		goto out;
	rc = push_rule_snapshot(uids, nuid, names, callers, npackages);
	if (rc)
		goto out;
	if (status_read(&active)) {
		rc = -EIO;
		goto out;
	}
	rc = -EINVAL;
	if (active.rules_generation != before.rules_generation + 1u ||
	    active.policy_updates != before.policy_updates + 1u ||
	    active.names_updates != before.names_updates + 1u ||
	    active.rules_errno || active.hidden_failed ||
	    active.package_names != 85u || active.hidden_names != 337u ||
	    active.hidden_guards < 6u || active.index_bytes == 0u ||
	    active.index_bytes >= 8u * 1024u * 1024u ||
	    active.package_pairs != 8363u || active.uid_pairs != 24786u ||
	    active.dir_pairs != 33149u)
		goto out;
	if (read_ack(send_rules_begin(&incomplete)) ||
	    read_ack(send_rules_batch(KAUX_SECTION_UIDS, 1u, uids,
				      sizeof(struct kaux_policy_rec))) ||
	    read_ack(send_end_cmd()) != -EINVAL || status_read(&after))
		goto out;
	if (after.rules_generation != active.rules_generation ||
	    after.policy_updates != active.policy_updates ||
	    after.names_updates != active.names_updates ||
	    after.package_names != 85u || after.hidden_names != 337u ||
	    after.package_pairs != 8363u || after.uid_pairs != 24786u ||
	    after.dir_pairs != 33149u || after.rules_errno != -EINVAL ||
	    after.hidden_guards < 6u ||
	    after.index_bytes != active.index_bytes ||
	    after.rules_stage != KAUX_RULE_STAGE_VALIDATE)
		goto out;
	printf("init: v11 report scale package_names=85 names=337 packages=8363 uids=24786 pairs=33149 guards=%u index_bytes=%u rollback PASS\n",
	       active.hidden_guards, active.index_bytes);
	/* Fill the old generation's budget, then shrink while adding the refused parent. */
	{
		unsigned int guarded = active.hidden_guards;
		unsigned int u;
		const char *replacement[] = { "com.replacement" };
		const unsigned int caller[] = { 10000u };
		for (u = 2000u; u < 2300u; u++) {
			char path[64];
			snprintf(path, sizeof(path), "/data/user/%u", u);
			if (mkdir(path, 0755) ||
			    read_ack(send_cmd_attrs(KAUX_CMD_REFRESH,
						    NLM_F_REQUEST | NLM_F_ACK,
						    NULL, 0)) ||
			    status_read(&after))
				goto out;
			if (after.hidden_guards == guarded)
				break;
			guarded = after.hidden_guards;
		}
		if (u == 2300u ||
		    push_rule_snapshot(NULL, 0u, replacement, caller, 1u) ||
		    status_read(&after) || after.rules_errno ||
		    after.hidden_guards != guarded + 1u ||
		    after.hidden_names != 1u ||
		    after.index_bytes >= active.index_bytes)
			goto out;
		printf("init: v11 new parent after full old index budget guards=%u candidate_bytes=%u PASS\n",
		       after.hidden_guards, after.index_bytes);
		active = after;
	}
	(void)unlink("/data/user/9999");
	rc = push_rule_snapshot(NULL, 0u, NULL, NULL, 0u);
	if (rc)
		goto out;
	if (status_read(&after)) {
		rc = -EIO;
		goto out;
	}
	if (after.rules_errno || after.package_pairs || after.uid_pairs ||
	    after.dir_pairs ||
	    after.rules_generation != active.rules_generation + 1u)
		rc = -EINVAL;
out:
	if (rc)
		printf("init: v11 report scale failed (%d)\n", rc);
	free(names);
	free(callers);
	free(uids);
	return rc;
}

static int push_names(const char *const *names, const unsigned int *callers,
		      int n)
{
	char **next_names;
	unsigned int *next_callers;
	int rc = -ENOMEM, i;

	if (n < 0)
		return -EINVAL;
	next_names = calloc(n ? (unsigned int)n : 1u, sizeof(*next_names));
	next_callers = calloc(n ? (unsigned int)n : 1u, sizeof(*next_callers));
	if (!next_names || !next_callers)
		goto out;
	for (i = 0; i < n; i++) {
		next_names[i] = strdup(names[i]);
		if (!next_names[i])
			goto out;
		next_callers[i] = callers[i];
	}
	rc = push_rule_snapshot(rule_uids, rule_uid_count, names, callers, n);
	if (rc)
		goto out;
	for (i = 0; i < (int)rule_name_count; i++)
		free(rule_names[i]);
	free(rule_names);
	free(rule_callers);
	rule_names = next_names;
	rule_callers = next_callers;
	rule_name_count = n;
	return 0;
out:
	if (next_names)
		for (i = 0; i < n; i++)
			free(next_names[i]);
	free(next_names);
	free(next_callers);
	return rc;
}

static int push_policy(const unsigned int *pairs, int npairs)
{
	unsigned int *next;
	int rc;

	if (npairs < 0)
		return -EINVAL;
	next = calloc(npairs ? (unsigned int)npairs * 2u : 1u, sizeof(*next));
	if (!next)
		return -ENOMEM;
	if (npairs)
		memcpy(next, pairs, (size_t)npairs * 2u * sizeof(*next));
	rc = push_rule_snapshot(pairs, npairs, (const char *const *)rule_names,
				rule_callers, rule_name_count);
	if (rc) {
		free(next);
		return rc;
	}
	free(rule_uids);
	rule_uids = next;
	rule_uid_count = npairs;
	return 0;
}

static int push_apks(const struct kaux_apk_rec *recs, int n)
{
	char reply[256];
	int got;

	printf("init: push BEGIN send\n");
	send_begin_cmd(KAUX_KIND_APKS);
	printf("init: push BEGIN sent\n");
	got = recv_into(reply, sizeof(reply));
	printf("init: push BEGIN reply %d\n", got);
	if (got > 0 && ((struct nlmsghdr *)reply)->nlmsg_type == NLMSG_ERROR &&
	    ((struct nlmsgerr *)NLMSG_DATA(reply))->error != 0) {
		printf("init: BEGIN refused: %d\n",
		       ((struct nlmsgerr *)NLMSG_DATA(reply))->error);
		return -1;
	}
	printf("init: push BATCH %d bytes\n", n * (int)sizeof(*recs));
	send_batch_cmd((unsigned int)n, recs, n * (int)sizeof(*recs));
	printf("init: push BATCH sent\n");
	got = recv_into(reply, sizeof(reply));
	printf("init: push BATCH reply %d\n", got);
	if (got > 0 && ((struct nlmsghdr *)reply)->nlmsg_type == NLMSG_ERROR &&
	    ((struct nlmsgerr *)NLMSG_DATA(reply))->error != 0) {
		printf("init: BATCH refused: %d\n",
		       ((struct nlmsgerr *)NLMSG_DATA(reply))->error);
		return -1;
	}
	printf("init: push END send\n");
	send_end_cmd();
	got = recv_into(reply, sizeof(reply));
	printf("init: push END reply %d\n", got);
	return 0;
}

static void drop_caches(void)
{
	int fd = open("/proc/sys/vm/drop_caches", O_WRONLY);

	if (fd >= 0) {
		write(fd, "3\n", 2);
		close(fd);
	}
}

/* The inode numbers of a directory, read from its entries: nothing is instantiated, which is what
 * lets the records name files whose inodes do not exist yet. */
// Read the numbers the kernel published for a block device and make its node, the way ueventd does:
// devtmpfs is a module in this image and does not load, so a partition node is not always there.
static int ueventd_by_name(const char *name, const char *sysname)
{
	char path[128], buf[64];
	int fd, n, maj, min;
	char dev[128];

	snprintf(dev, sizeof(dev), "/dev/%s", name);
	if (access(dev, F_OK) == 0) {
		printf("init: %s is already a node\n", dev);
		return 0;
	}
	snprintf(path, sizeof(path), "/sys/class/block/%s/dev", sysname);
	fd = open(path, O_RDONLY);
	if (fd < 0) {
		printf("init: cannot read %s: %s\n", path, strerror(errno));
		return -1;
	}
	n = read(fd, buf, sizeof(buf) - 1);
	close(fd);
	if (n <= 0)
		return -1;
	buf[n] = 0;
	if (sscanf(buf, "%d:%d", &maj, &min) != 2)
		return -1;
	if (mknod(dev, S_IFBLK | 0600, makedev(maj, min)))
		printf("init: mknod %s: %s\n", dev, strerror(errno));
	printf("init: node %s for %s (%d:%d)\n", dev, sysname, maj, min);
	return 0;
}

// Match whole arguments, including when the last one ends at the procfs newline.
static int cmdline_has(const char *word)
{
	FILE *file = fopen("/proc/cmdline", "r");
	char *line = NULL, *args, *arg;
	size_t capacity = 0;
	int found = 0;

	if (!file)
		return 0;
	if (getline(&line, &capacity, file) > 0) {
		args = line;
		while ((arg = strsep(&args, " \t\r\n\v\f")) != NULL) {
			if (strcmp(arg, word) == 0) {
				found = 1;
				break;
			}
		}
	}
	free(line);
	fclose(file);
	return found;
}

static unsigned long long now_us(void)
{
	struct timespec ts;

	clock_gettime(CLOCK_MONOTONIC, &ts);
	return (unsigned long long)ts.tv_sec * 1000000ull +
	       (unsigned long long)ts.tv_nsec / 1000ull;
}

// Mounting needs the directory to exist first, and nothing in this rootfs does until it is made.
static void fs_mount(const char *src, const char *dir, const char *type)
{
	int rc;
	if (mkdir(dir, 0755) && errno != EEXIST)
		printf("init: mkdir %s: %s\n", dir, strerror(errno));
	rc = mount(src, dir, type, 0, NULL);
	printf("init: mount %s on %s: %s\n", type, dir,
	       rc ? strerror(errno) : "ok");
}

static int dir_inos(const char *dir, const char **names,
		    unsigned long long *inos, int max)
{
	DIR *d = opendir(dir);
	struct dirent *e;
	int n = 0;

	if (d == NULL)
		return -1;
	while ((e = readdir(d)) != NULL && n < max) {
		if (e->d_name[0] == '.')
			continue;
		// Only a regular file can be an apk: the filesystem leaves a lost+found behind, and a
		// directory is not a file whose opens can be routed. d_type says so without instantiating
		// anything, which is what this walk exists to avoid.
		if (e->d_type != DT_REG)
			continue;
		names[n] = strdup(e->d_name);
		inos[n] = e->d_ino;
		n++;
	}
	closedir(d);
	return n;
}

static atomic_int g_done = 0;
static atomic_int g_errors = 0;

static int wait_child(pid_t pid, int *status)
{
	pid_t waited;

	if (pid <= 0) {
		printf("init: fork failed: %s\n", strerror(errno));
		return -1;
	}
	do {
		waited = waitpid(pid, status, 0);
	} while (waited < 0 && errno == EINTR);
	if (waited != pid) {
		printf("init: waitpid %d: %s\n", pid, strerror(errno));
		return -1;
	}
	return 0;
}

static int check_child(pid_t pid)
{
	int status;

	if (wait_child(pid, &status) < 0 || !WIFEXITED(status) ||
	    WEXITSTATUS(status) != 0) {
		atomic_fetch_add(&g_errors, 1);
		return -1;
	}
	return 0;
}

static void *worker(void *arg)
{
	long id = (long)arg;
	char path[128];
	char buf[64];
	int fd;

	for (int round = 0; round < NROUNDS; round++) {
		snprintf(path, sizeof(path), "/work/t%ld-%d", id, round);
		fd = open(path, O_CREAT | O_RDWR | O_TRUNC, 0600);
		if (fd < 0) {
			atomic_fetch_add(&g_errors, 1);
			continue;
		}
		if (write(fd, "abcdefgh", 8) != 8)
			atomic_fetch_add(&g_errors, 1);
		close(fd);
		fd = open(path, O_RDONLY);
		if (fd >= 0) {
			ssize_t got = read(fd, buf, sizeof(buf));
			if (got != 8 || memcmp(buf, "abcdefgh", 8) != 0)
				atomic_fetch_add(&g_errors, 1);
			close(fd);
		} else {
			atomic_fetch_add(&g_errors, 1);
		}
		if (unlink(path) != 0)
			atomic_fetch_add(&g_errors, 1);
		atomic_fetch_add(&g_done, 1);
	}
	return NULL;
}

static int start_workers(pthread_t *threads)
{
	int started = 0;

	for (long t = 0; t < NTHREADS; t++) {
		int rc = pthread_create(&threads[started], NULL, worker,
					(void *)t);

		if (rc) {
			printf("init: start worker %ld: %s\n", t, strerror(rc));
			atomic_fetch_add(&g_errors, 1);
		} else {
			started++;
		}
	}
	return started;
}

static void join_workers(pthread_t *threads, int started)
{
	for (int i = 0; i < started; i++) {
		int rc = pthread_join(threads[i], NULL);

		if (rc) {
			printf("init: join worker: %s\n", strerror(rc));
			atomic_fetch_add(&g_errors, 1);
		}
	}
	if (atomic_load(&g_done) != NTHREADS * NROUNDS) {
		printf("init: incomplete stress run, expected %d ops\n",
		       NTHREADS * NROUNDS);
		atomic_fetch_add(&g_errors, 1);
	}
}

static void load(const char *path)
{
	const char *params =
		cmdline_has("tosya.pure_vfs") ?
			"pure_vfs=1" :
			(cmdline_has("tosya.dir_compat") ? "fast_walk=0" : "");
	int fd, rc;

	fd = open(path, O_RDONLY | O_CLOEXEC);
	if (fd < 0) {
		printf("init: open %s: %s\n", path, strerror(errno));
		return;
	}
	rc = syscall(__NR_finit_module, fd, params, 0);
	printf("init: finit_module(%s) -> %d %s\n", params, rc,
	       rc ? strerror(errno) : "(loaded)");
	close(fd);
}

static int g_nomatch;
static unsigned long long g_tprev;

// The side-channel hunt (tosya.sc): its own translation unit, included here so one compile does it.
#include "sidechannel.inc"

#ifdef COLLIDE_PROBE
/* The mix-key names: len and both eight-byte edges fixed, only the middle moves. */
static void mix_base(char *out, unsigned int len, unsigned int tag)
{
	unsigned int i;

	for (i = 0; i < len; i++)
		out[i] = (char)('a' + ((i * 7u + tag * 3u) % 26u));
	out[len] = 0;
}

static void mix_cand(char *out, const char *base, unsigned int len,
		     unsigned int j)
{
	unsigned int mid = len - 16u;
	unsigned int i, v = j + 1u;

	memcpy(out, base, len);
	out[len] = 0;
	for (i = 0; i < 4u && i < mid; i++) {
		out[8u + i] = (char)('a' + (v % 26u));
		v /= 26u;
	}
	if (memcmp(out, base, len) == 0)
		out[8] = out[8] == 'a' ? 'b' : 'a';
}
#endif

int main(void)
{
	struct sockaddr_nl sa;
	struct stat st;
	struct timeval tv = { .tv_sec = 2, .tv_usec = 0 };
	char names_buf[NFILES][64];
	const char *names[NFILES];
	unsigned long long inos[NFILES];
	struct kaux_apk_rec recs[NFILES];
	struct kaux_status status = { 0 };
	int sc_mode, netlink_only;
	int n, i;

	int rc;

	/*
	 * devtmpfs first: the kernel makes the device nodes itself, so the disk below is at a path
	 * without this program having to know a major number.
	 */
	mkdir("/dev", 0755);
	fs_mount("devtmpfs", "/dev", "devtmpfs");
	fs_mount("proc", "/proc", "proc");
	fs_mount("sysfs", "/sys", "sysfs");
	// The command line is only readable once proc is up, which is why this is not a declaration.
	netlink_only = cmdline_has("tosya.netlink");
	sc_mode = !netlink_only && cmdline_has("tosya.sc");
	if (netlink_only)
		goto load_module;
	/*
	 * The files are on a disk, not in the initramfs: their inode numbers have to be the same ones
	 * a second look would find, and a tmpfs hands out new numbers from a counter every time.
	 */
	mkdir("/work", 0700);
	/*
	 * The way Android names a partition: ueventd makes a link under by-name for every label in
	 * the table, and a mount names that link instead of a controller path. This program is not
	 * ueventd, so it makes the link itself; the fallback is the node the kernel would have made.
	 */
	mkdir("/dev/block", 0755);
	mkdir("/dev/block/by-name", 0755);
	{
		const char *blk = "/dev/nvme0n1p1";

		if (ueventd_by_name("nvme0n1p1", "nvme0n1p1") != 0) {
			blk = "/dev/sda1";
			for (i = 0; i < 100; i++) {
				if (access("/sys/class/block/sda1/dev", F_OK) ==
				    0)
					break;
				usleep(50000);
			}
			ueventd_by_name("sda1", "sda1");
		}
		symlink(blk, "/dev/block/by-name/userdata");
		rc = mount("/dev/block/by-name/userdata", "/work", "ext4", 0,
			   NULL);
		if (rc)
			rc = mount(blk, "/work", "ext4", 0, NULL);
	}
	printf("init: by-name/userdata on /work: %s\n",
	       rc ? strerror(errno) : "ok");
	/*
	 * The protected parents have to exist before the module is loaded: it looks for them when it
	 * starts and again when a set arrives, and a parent it never found answers walks itself. They
	 * live on the disk, not on the initramfs: a negative dentry on ext4 is cached, so a name that is
	 * not there costs what a name nobody has costs -- which is the comparison this test is for.
	 */
	mkdir("/work/data", 0755);
	mkdir("/work/data/user", 0771);
	mkdir("/work/data/user/0", 0771);
	mkdir("/work/data/user/0/com.hidden.one", 0700);
	mkdir("/work/data/user/0/com.hidden.one/child", 0700);
	mkdir("/work/data/user/0/com.hidden.two", 0700);
	mkdir("/work/data/user/0/com.visible.one", 0700);
	mkdir("/work/data/user_de", 0771);
	mkdir("/work/data/user_de/0", 0771);
	mkdir("/work/data/user_de/0/com.hidden.one", 0700);
	mkdir("/data", 0755);
	if (mount("/work/data", "/data", NULL, MS_BIND, NULL) != 0)
		printf("init: bind /data: %s\n", strerror(errno));
load_module:
	if (!cmdline_has("tosya.noload"))
		load("/tosya.ko");

	/*
	 * The ratio a native-root detector reads: syscall 45 is truncate on an unpatched kernel, and the
	 * two shapes are a long absolute path and an empty one. The point of this module's fast path is
	 * that it adds nothing that grows with the name, so the ratio must stay where the kernel puts it.
	 * The side-channel run has its own timer and skips this one.
	 */
	if (!sc_mode && !netlink_only) {
		char longpath[128];
		char shortpath[33];
		enum { ITER = 20000 };
		unsigned long long tf = 0, te = 0, shortt = 0, freq = 0;
		unsigned long long a, b, c, d;

		memset(longpath, 'A', sizeof(longpath) - 1);
		longpath[0] = '/';
		longpath[sizeof(longpath) - 1] = '\0';
		memset(shortpath, 'A', sizeof(shortpath) - 1);
		shortpath[0] = '/';
		shortpath[sizeof(shortpath) - 1] = '\0';
		/* The counter the detector reads: a syscall costs a few hundred ticks, not micros. */
		asm volatile("mrs %0, cntfrq_el0" : "=r"(freq));
		syscall(45, longpath, 0x1000);
		syscall(45, "", 0x1000);
		syscall(45, shortpath, 0x1000);
		for (int i = 0; i < ITER; i++) {
			asm volatile("isb; mrs %0, cntvct_el0" : "=r"(a));
			syscall(45, longpath, 0x1000);
			asm volatile("isb; mrs %0, cntvct_el0" : "=r"(b));
			syscall(45, "", 0x1000);
			asm volatile("isb; mrs %0, cntvct_el0" : "=r"(c));
			syscall(45, shortpath, 0x1000);
			asm volatile("isb; mrs %0, cntvct_el0" : "=r"(d));
			tf += b - a;
			te += c - b;
			shortt += d - c;
		}
		printf("init: sc full=%.3fus empty=%.3fus short=%.3fus ratio=%.2f short_ratio=%.2f\n",
		       (double)tf / ((double)freq * ITER) * 1e6,
		       (double)te / ((double)freq * ITER) * 1e6,
		       (double)shortt / ((double)freq * ITER) * 1e6,
		       te ? (double)tf / (double)te : 0.0,
		       te ? (double)shortt / (double)te : 0.0);
	}

	/*
	 * What one walk into a protected parent costs above a walk into any other directory. Both names are the
	 * same length and both are absent, so the filesystem does the same work in both cases and the difference
	 * is this module: the guard test, the caller bitmap and the key it does not have to finish. Measured in
	 * the same boot, which is what makes the number small enough to see. Off unless asked for: it creates six
	 * hundred entries and makes forty thousand syscalls, and a run that is checking something else should not
	 * pay for that or have its own numbers disturbed by it.
	 */
	if (cmdline_has("tosya.gcost")) {
		char guarded[64];
		char plain[64];
		enum { PAIR = 20000 };
		unsigned long long freq = 0, ga = 0, pl = 0, a, b, c;
		int i;

		snprintf(guarded, sizeof(guarded), "/data/user/0/absent-%s",
			 "A");
		/*
		 * The directory the plain name goes into has to have the shape of the guarded one, or the difference
		 * measured here is the filesystem's index and not this module. It is filled with the same number of
		 * names as /data/user/0 holds before the loop below starts.
		 */
		mkdir("/data/local", 0755);
		mkdir("/data/local/tmp", 0777);
		mkdir("/data/local/tmp/big", 0700);
		snprintf(plain, sizeof(plain), "/data/local/tmp/big/absent-%s",
			 "A");
		for (i = 0; i < 600; i++) {
			char mk[64];
			int fd;

			snprintf(mk, sizeof(mk), "/data/local/tmp/big/e%d", i);
			fd = open(mk, O_CREAT | O_RDONLY, 0600);
			if (fd >= 0)
				close(fd);
		}
		printf("init: guard-cost filling done\n");
		asm volatile("mrs %0, cntfrq_el0" : "=r"(freq));
		syscall(45, guarded, 0x1000);
		syscall(45, plain, 0x1000);
		for (int i = 0; i < PAIR; i++) {
			asm volatile("isb; mrs %0, cntvct_el0" : "=r"(a));
			syscall(45, guarded, 0x1000);
			asm volatile("isb; mrs %0, cntvct_el0" : "=r"(b));
			syscall(45, plain, 0x1000);
			asm volatile("isb; mrs %0, cntvct_el0" : "=r"(c));
			ga += b - a;
			pl += c - b;
		}
		printf("init: guard-cost guarded=%.1fns plain=%.1fns delta=%.1fns\n",
		       (double)ga / ((double)freq * PAIR) * 1e9,
		       (double)pl / ((double)freq * PAIR) * 1e9,
		       ((double)ga - (double)pl) / ((double)freq * PAIR) * 1e9);
	}

	g_fd = socket(AF_NETLINK, SOCK_RAW, NETLINK_GENERIC);
	memset(&sa, 0, sizeof(sa));
	sa.nl_family = AF_NETLINK;
	bind(g_fd, (void *)&sa, sizeof(sa));
	// A reply that never comes is not a hang: a request the module answers nothing to is fine.
	setsockopt(g_fd, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv));
	{
		char buf[4096];
		char nm[] = "tosya";
		struct nlmsghdr *nlh = (void *)buf;
		struct genlmsghdr *gh;
		int total = NLMSG_HDRLEN + GENL_HDRLEN;
		struct nlattr *a;

		memset(buf, 0, sizeof(buf));
		nlh->nlmsg_type = GENL_ID_CTRL;
		nlh->nlmsg_flags = NLM_F_REQUEST;
		nlh->nlmsg_seq = 1;
		gh = (void *)NLMSG_DATA(nlh);
		gh->cmd = CTRL_CMD_GETFAMILY;
		gh->version = 1;
		a = (void *)(buf + total);
		a->nla_type = CTRL_ATTR_FAMILY_NAME;
		a->nla_len = NLA_HDRLEN + sizeof(nm);
		memcpy((char *)a + NLA_HDRLEN, nm, sizeof(nm));
		total += NLA_ALIGN(a->nla_len);
		nlh->nlmsg_len = total;
		send(g_fd, buf, total, 0);
		n = recv(g_fd, buf, sizeof(buf), 0);
		if (n >= (int)(NLMSG_HDRLEN + GENL_HDRLEN)) {
			struct nlmsghdr *r = (void *)buf;
			if (r->nlmsg_type != NLMSG_ERROR &&
			    r->nlmsg_len >= NLMSG_HDRLEN + GENL_HDRLEN) {
				int msg_len = (int)r->nlmsg_len < n ?
						      (int)r->nlmsg_len :
						      n;
				struct genlmsghdr *rg = (void *)NLMSG_DATA(r);
				int left = msg_len - NLMSG_HDRLEN - GENL_HDRLEN;
				struct nlattr *ra =
					(void *)((char *)rg + GENL_HDRLEN);
				for (; left >= NLA_HDRLEN &&
				       ra->nla_len >= NLA_HDRLEN &&
				       ra->nla_len <= left;
				     left -= NLA_ALIGN(ra->nla_len),
				     ra = (void *)((char *)ra +
						   NLA_ALIGN(ra->nla_len)))
					if ((ra->nla_type & NLA_TYPE_MASK) ==
						    CTRL_ATTR_FAMILY_ID &&
					    ra->nla_len >= NLA_HDRLEN + 2) {
						unsigned short id;
						memcpy(&id,
						       (char *)ra + NLA_HDRLEN,
						       2);
						g_family = id;
					}
			}
		}
	}
	printf("init: %d cpus, family %d\n", (int)sysconf(_SC_NPROCESSORS_ONLN),
	       g_family);
	if (g_family <= 0) {
		if (netlink_only || !cmdline_has("tosya.noload"))
			atomic_fetch_add(&g_errors, 1);
		printf("init: no family, stopping\n");
		goto out;
	}
	if (cmdline_has("tosya.pure_vfs")) {
		struct kaux_status cst = { 0 };

		if (status_read(&cst) != 0 ||
		    (cst.flags & KAUX_F_DIR_COMPAT) == 0u ||
		    (cst.flags & KAUX_F_LOOKUP_FAST) != 0u ||
		    (cst.flags & KAUX_F_D_LOOKUP) != 0u) {
			printf("init: pure_vfs mode expected KAUX_F_DIR_COMPAT without KAUX_F_LOOKUP_FAST/KAUX_F_D_LOOKUP, got flags=0x%x\n",
			       cst.flags);
			atomic_fetch_add(&g_errors, 1);
		} else {
			printf("init: pure_vfs forced fallback active (flags=0x%x)\n",
			       cst.flags);
		}
	} else if (cmdline_has("tosya.dir_compat")) {
		struct kaux_status cst = { 0 };

		if (status_read(&cst) != 0 ||
		    (cst.flags & KAUX_F_DIR_COMPAT) == 0u ||
		    (cst.flags & KAUX_F_LOOKUP_FAST) != 0u) {
			printf("init: dir_compat mode expected KAUX_F_DIR_COMPAT without KAUX_F_LOOKUP_FAST, got flags=0x%x\n",
			       cst.flags);
			atomic_fetch_add(&g_errors, 1);
		} else {
			printf("init: dir_compat forced fallback active (flags=0x%x)\n",
			       cst.flags);
		}
	}
	if (!sc_mode) {
		if (check_rules_roundtrip())
			atomic_fetch_add(&g_errors, 1);
		if (check_rules_report_scale())
			atomic_fetch_add(&g_errors, 1);
		if (check_batch_abort(0))
			atomic_fetch_add(&g_errors, 1);
		if (check_batch_abort(1))
			atomic_fetch_add(&g_errors, 1);
		if (netlink_only)
			goto out;
	}

	/* The files exist once, so their names and numbers are real, and then their inodes are let go:
	 * what the records name is what a later open will build again. */
	// The cache goes first, so every open builds its inode again and the rule reaches it through the
	// hook rather than through the sweep a push runs.
	drop_caches();
	for (i = 0; i < NFILES; i++) {
		snprintf(names_buf[i], sizeof(names_buf[i]), "f%03d", i);
		char p[128];
		snprintf(p, sizeof(p), "/work/%s", names_buf[i]);
		int fd = open(p, O_CREAT | O_WRONLY, 0644);
		write(fd, "x", 1);
		close(fd);
	}
	drop_caches();
	n = dir_inos("/work", names, inos, NFILES);
	printf("init: %d files named from the directory\n", n);
	for (i = 0; i < n; i++) {
		recs[i].ino = (uint64_t)inos[i];
		recs[i].op = KAUX_OP_ADD;
		recs[i].uid = 10000u + 123u;
		recs[i].dev = 0;
		recs[i].pad = 0;
		char p[128];
		snprintf(p, sizeof(p), "/work/%s", names[i]);
		if (stat(p, &st) == 0) {
			recs[i].dev = (uint32_t)st.st_dev;
			recs[i].ino = (uint64_t)st.st_ino;
		}
	}
	g_nomatch = cmdline_has("tosya.nomatch");
	g_tprev = now_us();
	if (g_nomatch)
		for (i = 0; i < n; i++)
			recs[i].ino |= 1ULL
				       << 32; /* a number no file can have */
	// One stream per file: the module answers each end with its own line saying how many of its
	// records met an inode, so a file that was never met is named by the pair.
	if (cmdline_has("tosya.probe")) {
		for (i = 0; i < n; i++) {
			struct kaux_apk_rec one = recs[i];
			struct stat st;
			char p[128];
			int sr;

			snprintf(p, sizeof(p), "/work/%s", names[i]);
			sr = stat(p, &st);
			printf("init: probe %d %s ino=%llu dev=%u stat=%d", i,
			       names[i], (unsigned long long)one.ino, one.dev,
			       sr);
			puts("");
			push_apks(&one, 1);
		}
	}
	printf("init: pushing %d records\n", n);
	push_apks(recs, n);
	status_read(&status);
	printf("init: t_push %llu ms", (now_us() - g_tprev) / 1000ull);
	puts("");
	g_tprev = now_us();
	printf("init: after push: inodes=%u offered=%u updates=%u\n",
	       status.apk_inodes, status.apk_offered, status.apk_updates);

	// The side-channel hunt: the whole run is its own experiments, and it powers off at the end.
	if (sc_mode)
		sc_main();

	/*
	 * The directory half. The records above named this process's own apk, and the open loop below
	 * is what gives it that identity -- so the walk that follows is the one an app makes.
	 */
	status_read(&status);
	{
		struct stat d;
		unsigned long long t0;
		int r_hidden, r_visible, r_de, r_other;

		/*
		 * The names this process may not see, published for the caller the records named
		 * (uid 10123). A second name is published for a caller this process is not, which is
		 * the control: the same walk, a different caller, visible.
		 */
		/*
		 * One stream carries the whole set: a second stream's END would replace the first. Both
		 * names go up together, one per caller.
		 */
		{
			static const char *const both[] = { "com.hidden.one",
							    "com.hidden.two" };
			static const unsigned int who[] = { 10000u + 123u,
							    10000u + 124u };

			r_hidden = push_names(both, who, 2);
			r_other = r_hidden;
		}

		/* Without an identity every name is visible: the walk has not been told who is asking. */
		r_visible = stat("/data/user/0/com.hidden.one", &d);
		printf("init: before identity hidden-name stat=%d\n",
		       r_visible);

		/*
	 * The identity comes from the framework, not from a name: a change of uid marks the task, and the
	 * first open of a file the records name gives it that app's number. Only then is the walk asked
	 * a question it can answer for a caller.
	 */
		drop_caches();
		{
			/*
		 * A child does the asking: the identity is taken by changing uid and then opening a file the
		 * records name, and a process that has done that is no longer root -- the parent keeps root
		 * for the poweroff at the end.
		 */
			pid_t kid = fork();

			if (kid == 0) {
				int fd;

				if (setuid(10000u + 123u) != 0) {
					printf("init: setuid failed: %s\n",
					       strerror(errno));
					_exit(2);
				}
				fd = open("/work/f000", O_RDONLY);
				if (fd >= 0)
					close(fd);

				r_hidden =
					stat("/data/user/0/com.hidden.one", &d);
				r_visible = stat("/data/user/0/com.visible.one",
						 &d);
				r_de = stat("/data/user_de/0/com.hidden.one",
					    &d);
				r_other =
					stat("/data/user/0/com.hidden.two", &d);
				printf("init: dir hidden=%d(%s) visible=%d de=%d(%s) other-caller=%d\n",
				       r_hidden,
				       r_hidden ? strerror(errno) : "visible",
				       r_visible, r_de,
				       r_de ? strerror(errno) : "visible",
				       r_other);

				if (r_hidden == 0 || r_de == 0 ||
				    r_visible != 0 || r_other != 0) {
					printf("init: DIR HIDING FAILED hidden=%d de=%d visible=%d other=%d\n",
					       r_hidden, r_de, r_visible,
					       r_other);
					_exit(1);
				}
				printf("init: DIR HIDING OK\n");

				/*
			 * The three answers, interleaved: a batch of one name, then of the next, rotating
			 * which goes first so the order cannot decide the result. Each round reports its own
			 * numbers, and the median of the rounds is what the verdict uses.
			 */
				{
					enum { ROUNDS = 41, BATCH = 128 };
					unsigned long long sum[3] = { 0, 0, 0 };
					unsigned long long per[3][ROUNDS];
					static const char *const path3[3] = {
						"/data/user/0/com.hidden.one",
						"/data/user/0/com.visible.one",
						"/data/user/0/com.absent.one",
					};
					int r, k, b;

					for (r = 0; r < ROUNDS; r++) {
						for (k = 0; k < 3; k++) {
							const int which =
								(k + r) % 3;

							t0 = now_us();
							for (b = 0; b < BATCH;
							     b++)
								(void)stat(
									path3[which],
									&d);
							per[which][r] =
								now_us() - t0;
							sum[which] +=
								per[which][r];
						}
					}
					for (k = 0; k < 3; k++) {
						int j, a;

						for (j = 1; j < ROUNDS; j++) {
							const unsigned long long
								v = per[k][j];

							for (a = j - 1;
							     a >= 0 &&
							     per[k][a] > v;
							     a--)
								per[k][a + 1] =
									per[k]
									   [a];
							per[k][a + 1] = v;
						}
						printf("init: t_%s median %llu us / %d (mean %llu)\n",
						       k == 0 ?
							       "hidden" :
							       (k == 1 ?
									"visible" :
									"absent"),
						       per[k][ROUNDS / 2],
						       BATCH,
						       sum[k] /
							       (unsigned long long)
								       ROUNDS);
					}
				}
				_exit(0);
			}
			check_child(kid);
		}
	}

	/*
	 * The uid half of the same question: a cgroup lists a running package as uid_<n>, and an app zygote
	 * reaches that listing with search only -- it never needs to read the directory, it asks for names it
	 * can make up. So the name itself has to answer as absent for the callers that hide that uid.
	 */
	mkdir("/sys/fs/cgroup", 0755);
	if (mount("cgroup2", "/sys/fs/cgroup", "cgroup2", 0, NULL) != 0)
		printf("init: cgroup2 mount: %s\n", strerror(errno));
	mkdir("/sys/fs/cgroup/apps", 0755);
	mkdir("/sys/fs/cgroup/apps/uid_10350", 0755);
	mkdir("/sys/fs/cgroup/apps/uid_10124", 0755);
	/* A system uid is listed under system/, and its name has no app id in it at all. */
	mkdir("/sys/fs/cgroup/system", 0755);
	mkdir("/sys/fs/cgroup/system/uid_999", 0755);
	/* A second user's app: the uid carries the user id (999), and the name carries the whole uid. */
	mkdir("/sys/fs/cgroup/apps/uid_99910350", 0755);
	{
		static const unsigned int pairs[] = {
			10000u + 123u,
			10350u,
			10000u + 123u,
			999u,
			999u * 100000u + 10000u + 123u,
			999u * 100000u + 10350u,
		};

		static const char *const one[] = { "com.hidden.one" };
		static const unsigned int who[] = { 10000u + 123u };

		printf("init: policy push %d\n", push_policy(pairs, 3));
		/* The set is applied by the names stream: it is where the uid names are derived too. */
		if (push_names(one, who, 1) != 0)
			printf("init: names push failed\n");
	}
	{
		pid_t kid = fork();

		if (kid == 0) {
			struct stat d;
			unsigned long long t0;
			int r_hidden, r_visible, r_absent, r_sys;

			if (setuid(10000u + 123u) != 0)
				_exit(2);
			/* The tag comes from the transition itself; nothing else names this process. */
			r_hidden = stat("/sys/fs/cgroup/apps/uid_10350", &d);
			r_visible = stat("/sys/fs/cgroup/apps/uid_10124", &d);
			r_absent = stat("/sys/fs/cgroup/apps/uid_99999", &d);
			{
				/* Through the hidden directory: the walk has to resolve the name first. */
				int r_child = stat(
					"/data/user/0/com.hidden.one/child",
					&d);
				int dir_fd = open(
					"/sys/fs/cgroup/apps/uid_10350",
					O_RDONLY | O_DIRECTORY | O_CLOEXEC);

				if (dir_fd >= 0)
					close(dir_fd);
				printf("init: through hidden dir: child=%d dirfd=%d(%s)\n",
				       r_child, dir_fd,
				       dir_fd >= 0 ? "opened" :
						     strerror(errno));
				if (r_child == 0 || dir_fd >= 0)
					_exit(1);
			}
			r_sys = stat("/sys/fs/cgroup/system/uid_999", &d);
			printf("init: cgroup hidden=%d(%s) visible=%d absent=%d(%s) sysuid=%d(%s)\n",
			       r_hidden, r_hidden ? strerror(errno) : "visible",
			       r_visible, r_absent,
			       r_absent ? strerror(errno) : "visible", r_sys,
			       r_sys ? strerror(errno) : "visible");
			if (r_hidden == 0 || r_visible != 0 || r_absent == 0 ||
			    r_sys == 0)
				_exit(1);

			{
				enum { ROUNDS = 41, BATCH = 128 };
				unsigned long long per[3][ROUNDS];
				static const char *const p3[3] = {
					"/sys/fs/cgroup/apps/uid_10350",
					"/sys/fs/cgroup/apps/uid_10124",
					"/sys/fs/cgroup/apps/uid_99999",
				};
				int r, k, b;

				for (r = 0; r < ROUNDS; r++) {
					for (k = 0; k < 3; k++) {
						const int which = (k + r) % 3;

						t0 = now_us();
						for (b = 0; b < BATCH; b++)
							(void)stat(p3[which],
								   &d);
						per[which][r] = now_us() - t0;
					}
				}
				for (k = 0; k < 3; k++) {
					int j, a;

					for (j = 1; j < ROUNDS; j++) {
						const unsigned long long v =
							per[k][j];

						for (a = j - 1;
						     a >= 0 && per[k][a] > v;
						     a--)
							per[k][a + 1] =
								per[k][a];
						per[k][a + 1] = v;
					}
					printf("init: cg_%s median %llu us / %d\n",
					       k == 0 ? "hidden" :
							(k == 1 ? "visible" :
								  "absent"),
					       per[k][ROUNDS / 2], BATCH);
				}
			}
			_exit(0);
		}
		check_child(kid);
	}

	{
		/* An untagged task keeps the tree: the hiding is per caller, not a property of the path. */
		struct stat d;
		int r_system_side = stat("/sys/fs/cgroup/system/uid_999", &d);

		printf("init: cgroup untagged sees uid_999=%d\n",
		       r_system_side);
		if (r_system_side != 0)
			atomic_fetch_add(&g_errors, 1);
	}
	{
		pid_t kid = fork();

		if (kid == 0) {
			struct stat d;
			int r_other_user;

			if (setuid(999u * 100000u + 10000u + 123u) != 0)
				_exit(2);
			r_other_user =
				stat("/sys/fs/cgroup/apps/uid_99910350", &d);
			printf("init: cgroup user-999 hidden=%d(%s)\n",
			       r_other_user,
			       r_other_user ? strerror(errno) : "visible");
			_exit(r_other_user == 0 ? 1 : 0);
		}
		check_child(kid);
	}

	/*
	 * Modules A, B, C kernel-runtime verification:
	 *  - Module A: /data/app stat_guard + /data/user/0 & /data/user_de/0 live-delta getattr
	 *  - Module B: /sys/fs/cgroup root DIR_SCOPE_UID (uid_<n> hidden, pkg/control visible)
	 *  - Module C: /data/media/0/Android/{data,obb,media} lookup + mkdir EACCES + readdir filter
	 */
	{
		static const char *const mod_names[] = {
			"com.hidden.one", "com.app.h1", "com.app.h2",
			"com.app.h3",	  "com.app.h4", "com.app.h5",
			"com.sys.h1",	  "com.sys.h2", "com.sys.h3",
			"com.sys.h4",	  "com.app.h1", "com.app.h2",
		};
		static const unsigned int mod_callers[] = {
			10123u, 10123u, 10123u, 10123u, 10123u, 10123u,
			10123u, 10123u, 10123u, 10123u, 10124u, 10124u,
		};
		static const uint16_t mod_flags[] = {
			KAUX_NAME_F_DATA_APP,
			KAUX_NAME_F_DATA_APP,
			KAUX_NAME_F_DATA_APP,
			KAUX_NAME_F_DATA_APP,
			KAUX_NAME_F_DATA_APP,
			KAUX_NAME_F_DATA_APP,
			0u,
			0u,
			0u,
			0u,
			KAUX_NAME_F_DATA_APP,
			KAUX_NAME_F_DATA_APP,
		};
		static const unsigned int mod_uids[] = {
			10123u,
			10350u,
			10123u,
			999u,
		};
		struct stat real_app, real_user, real_de, real_pcur, real_pref,
			real_ext;

		mkdir("/data/app", 0755);
		mkdir("/data/misc", 0755);
		mkdir("/data/misc/profiles", 0755);
		mkdir("/data/misc/profiles/cur", 0755);
		mkdir("/data/misc/profiles/cur/0", 0755);
		mkdir("/data/misc/profiles/ref", 0755);
		for (int k = 0; k < 24; k++) {
			char p[64];
			snprintf(p, sizeof(p), "/data/app/app_%02d", k);
			mkdir(p, 0755);
		}
		for (int k = 0; k < 20; k++) {
			char p[64];
			snprintf(p, sizeof(p), "/data/user/0/u_%02d", k);
			mkdir(p, 0755);
			snprintf(p, sizeof(p), "/data/user_de/0/ud_%02d", k);
			mkdir(p, 0755);
			snprintf(p, sizeof(p),
				 "/data/misc/profiles/cur/0/p_%02d", k);
			mkdir(p, 0755);
			snprintf(p, sizeof(p), "/data/misc/profiles/ref/p_%02d",
				 k);
			mkdir(p, 0755);
		}
		mkdir("/data/user/0/com.app.h1", 0755);
		mkdir("/data/misc/profiles/cur/0/com.hidden.one", 0755);
		mkdir("/data/misc/profiles/cur/0/com.visible.one", 0755);
		mkdir("/data/misc/profiles/ref/com.hidden.one", 0755);
		mkdir("/data/misc/profiles/ref/com.visible.one", 0755);
		mkdir("/sys/fs/cgroup/uid_10350", 0755);
		mkdir("/sys/fs/cgroup/uid_10124", 0755);
		mkdir("/sys/fs/cgroup/com.hidden.one", 0755);

		mkdir("/data/media", 0755);
		mkdir("/data/media/0", 0755);
		mkdir("/data/media/0/Android", 0755);
		mkdir("/data/media/0/Android/data", 0777);
		chmod("/data/media/0/Android/data", 0777);
		mkdir("/data/media/0/Android/obb", 0777);
		chmod("/data/media/0/Android/obb", 0777);
		mkdir("/data/media/0/Android/media", 0777);
		chmod("/data/media/0/Android/media", 0777);
		mkdir("/data/media/0/Android/data/com.hidden.one", 0755);
		mkdir("/data/media/0/Android/data/COM.HIDDEN.ONE", 0755);
		mkdir("/data/media/0/Android/data/com.visible.one", 0755);
		mkdir("/data/media/0/Android/obb/com.hidden.one", 0755);
		mkdir("/data/media/0/Android/obb/com.visible.one", 0755);
		mkdir("/data/media/0/Android/media/com.hidden.one", 0755);
		mkdir("/data/media/0/Android/media/com.visible.one", 0755);

		/*
		 * Pre-open /data/media/0/Android/data BEFORE the target rule set
		 * hides com.hidden.one, and warm positive hidden dentries while
		 * masks remain cold. In normal/dir_compat mode (iterate_dir hooked),
		 * open before any guard exists; in pure_vfs mode (iterate_dir hook
		 * disabled -> inode->i_fop fallback), arm the guard with an
		 * unrelated package first so pre_ext_fd exercises live rule updates
		 * across an already-open directory fd.
		 */
		if (cmdline_has("tosya.pure_vfs")) {
			static const char *const seed_names[] = {
				"com.seed.only"
			};
			static const unsigned int seed_callers[] = { 10199u };

			if (push_rule_snapshot(NULL, 0u, seed_names,
					       seed_callers, 1u) != 0) {
				printf("init: pure_vfs seed rules push failed\n");
				atomic_fetch_add(&g_errors, 1);
			}
		}
		int pre_ext_fd = open("/data/media/0/Android/data",
				      O_RDONLY | O_DIRECTORY);
		if (pre_ext_fd < 0) {
			printf("init: pre_ext_fd open failed\n");
			atomic_fetch_add(&g_errors, 1);
		}

		if (push_rule_snapshot_flags(mod_uids, 2u, mod_names,
					     mod_callers, mod_flags,
					     12u) != 0) {
			printf("init: v12 module A/B/C rules push failed\n");
			atomic_fetch_add(&g_errors, 1);
		}
		(void)stat("/data/user/0/com.hidden.one", &real_ext);
		(void)stat("/data/media/0/Android/data/com.hidden.one",
			   &real_ext);
		if (stat("/data/app", &real_app) != 0 ||
		    stat("/data/user/0", &real_user) != 0 ||
		    stat("/data/user_de/0", &real_de) != 0 ||
		    stat("/data/misc/profiles/cur/0", &real_pcur) != 0 ||
		    stat("/data/misc/profiles/ref", &real_pref) != 0 ||
		    stat("/data/media/0/Android/data", &real_ext) != 0) {
			printf("init: v12 root stat failed\n");
			atomic_fetch_add(&g_errors, 1);
		} else {
			/* Root must see both entries in readdir and /sys/fs/cgroup/uid_10350. */
			DIR *rd = opendir("/data/media/0/Android/media");
			int seen_h = 0, seen_v = 0;
			struct stat d;

			if (rd != NULL) {
				struct dirent *de;
				while ((de = readdir(rd)) != NULL) {
					if (strcmp(de->d_name,
						   "com.hidden.one") == 0)
						seen_h = 1;
					if (strcmp(de->d_name,
						   "com.visible.one") == 0)
						seen_v = 1;
				}
				closedir(rd);
			}
			if (!seen_h || !seen_v ||
			    stat("/sys/fs/cgroup/uid_10350", &d) != 0) {
				printf("init: v12 root view broken seen_h=%d seen_v=%d\n",
				       seen_h, seen_v);
				atomic_fetch_add(&g_errors, 1);
			}

			/* Caller 10123: hides 6 /data/app, 10 user/user_de, uid_10350, ext Android dirs. */
			pid_t kid = fork();
			if (kid == 0) {
				struct stat sa, su, sde, spcur, spref, sext,
					tmp;
				const char *ext_dirs[3] = {
					"/data/media/0/Android/data",
					"/data/media/0/Android/obb",
					"/data/media/0/Android/media",
				};

				if (setuid(10123u) != 0)
					_exit(2);
				/*
				 * Probe openat2(RESOLVE_CACHED) FIRST while target dentries
				 * are warm positive and mask dentries are still cold (-EAGAIN
				 * parity with cold absent name), then probe openat(O_RDONLY)
				 * to warm negative mask dentries and re-check RESOLVE_CACHED
				 * (-ENOENT parity), plus pre-opened dir fd getdents64.
				 */
				{
					int hfd, rc_h, rc_a, eh_c = 0, ea_c = 0,
							     eh_w = 0, ea_w = 0;
					const int is_compat =
						cmdline_has("tosya.dir_compat");
					const int is_pure =
						cmdline_has("tosya.pure_vfs");

					rc_h = probe_openat2_cached(
						"/data/user/0/com.app.h1",
						&eh_c);
					rc_a = probe_openat2_cached(
						"/data/user/0/com.absent.rcached.cold",
						&ea_c);
					if (rc_h == 0 || rc_a == 0 ||
					    eh_c != EAGAIN || ea_c != EAGAIN) {
						printf("init: cold openat2(RESOLVE_CACHED) FAILED rh=%d(e=%d) ra=%d(e=%d)\n",
						       rc_h, eh_c, rc_a, ea_c);
						_exit(25);
					}

					errno = 0;
					hfd = openat(AT_FDCWD,
						     "/data/user/0/com.app.h1",
						     O_RDONLY | O_DIRECTORY);
					if (hfd >= 0 || errno != ENOENT) {
						printf("init: warm openat /data/user/0/com.app.h1 FAILED fd=%d errno=%d\n",
						       hfd, errno);
						_exit(15);
					}
					errno = 0;
					hfd = openat(
						AT_FDCWD,
						"/data/user/0/com.hidden.one",
						O_RDONLY | O_DIRECTORY);
					if (hfd >= 0 || errno != ENOENT) {
						printf("init: warm openat /data/user/0/com.hidden.one FAILED fd=%d errno=%d\n",
						       hfd, errno);
						_exit(15);
					}
					errno = 0;
					hfd = openat(
						AT_FDCWD,
						"/data/user/0/com.absent.rcached.cold",
						O_RDONLY | O_DIRECTORY);
					if (hfd >= 0 || errno != ENOENT) {
						printf("init: warm openat absent control FAILED fd=%d errno=%d\n",
						       hfd, errno);
						_exit(26);
					}
					rc_h = probe_openat2_cached(
						"/data/user/0/com.app.h1",
						&eh_w);
					rc_a = probe_openat2_cached(
						"/data/user/0/com.absent.rcached.cold",
						&ea_w);
					if (rc_h == 0 || rc_a == 0 ||
					    (!is_compat && !is_pure &&
					     (eh_w != ENOENT ||
					      ea_w != ENOENT)) ||
					    (is_compat && (eh_w != ea_w ||
							   (ea_w != ENOENT &&
							    ea_w != EAGAIN))) ||
					    (is_pure && ((eh_w != EAGAIN &&
							  eh_w != ENOENT) ||
							 (ea_w != EAGAIN &&
							  ea_w != ENOENT)))) {
						printf("init: warm openat2(RESOLVE_CACHED) FAILED compat=%d pure=%d rh=%d(e=%d) ra=%d(e=%d)\n",
						       is_compat, is_pure, rc_h,
						       eh_w, rc_a, ea_w);
						_exit(27);
					}

					errno = 0;
					hfd = openat(
						AT_FDCWD,
						"/data/media/0/Android/data/com.hidden.one",
						O_RDONLY | O_DIRECTORY);
					if (hfd >= 0 || errno != ENOENT) {
						printf("init: warm openat Android/data/com.hidden.one FAILED fd=%d errno=%d\n",
						       hfd, errno);
						_exit(16);
					}
					if (pre_ext_fd >= 0) {
						int dfd = dup(pre_ext_fd);
						DIR *pdd =
							dfd >= 0 ?
								fdopendir(dfd) :
								NULL;
						int psh = 0, psv = 0;

						if (pdd == NULL)
							_exit(17);
						rewinddir(pdd);
						for (;;) {
							struct dirent *de =
								readdir(pdd);
							if (de == NULL)
								break;
							if (strcmp(de->d_name,
								   "com.hidden.one") ==
								    0 ||
							    strcmp(de->d_name,
								   "COM.HIDDEN.ONE") ==
								    0)
								psh = 1;
							if (strcmp(de->d_name,
								   "com.visible.one") ==
							    0)
								psv = 1;
						}
						closedir(pdd);
						if (psh || !psv) {
							printf("init: pre-opened fd readdir FAILED psh=%d psv=%d\n",
							       psh, psv);
							_exit(18);
						}
					}
					printf("init: openat2(RESOLVE_CACHED) cold/warm + warm openat + pre-opened fd readdir PASS\n");
				}
				if (stat("/data/app", &sa) != 0 ||
				    stat("/data/user/0", &su) != 0 ||
				    stat("/data/user_de/0", &sde) != 0 ||
				    stat("/data/misc/profiles/cur/0", &spcur) !=
					    0 ||
				    stat("/data/misc/profiles/ref", &spref) !=
					    0 ||
				    stat("/data/media/0/Android/data", &sext) !=
					    0)
					_exit(3);
				printf("init: modA caller=10123 app nlink=%lu(real=%lu) size=%lld(real=%lld) blk=%lld(real=%lld) user=%lu(real=%lu) de=%lu(real=%lu) pcur=%lu(real=%lu) pref=%lu(real=%lu) ext=%lu(real=%lu)\n",
				       (unsigned long)sa.st_nlink,
				       (unsigned long)real_app.st_nlink,
				       (long long)sa.st_size,
				       (long long)real_app.st_size,
				       (long long)sa.st_blocks,
				       (long long)real_app.st_blocks,
				       (unsigned long)su.st_nlink,
				       (unsigned long)real_user.st_nlink,
				       (unsigned long)sde.st_nlink,
				       (unsigned long)real_de.st_nlink,
				       (unsigned long)spcur.st_nlink,
				       (unsigned long)real_pcur.st_nlink,
				       (unsigned long)spref.st_nlink,
				       (unsigned long)real_pref.st_nlink,
				       (unsigned long)sext.st_nlink,
				       (unsigned long)real_ext.st_nlink);
				if (sa.st_nlink != real_app.st_nlink - 6u ||
				    sa.st_size > real_app.st_size ||
				    sa.st_blocks > real_app.st_blocks ||
				    su.st_nlink != real_user.st_nlink - 10u ||
				    sde.st_nlink != real_de.st_nlink - 10u ||
				    spcur.st_nlink !=
					    real_pcur.st_nlink - 10u ||
				    spref.st_nlink !=
					    real_pref.st_nlink - 10u ||
				    sext.st_nlink != real_ext.st_nlink)
					_exit(4);
				if (stat("/data/misc/profiles/cur/0/com.hidden.one",
					 &tmp) == 0 ||
				    errno != ENOENT ||
				    stat("/data/misc/profiles/ref/com.hidden.one",
					 &tmp) == 0 ||
				    errno != ENOENT ||
				    stat("/data/misc/profiles/cur/0/com.visible.one",
					 &tmp) != 0 ||
				    stat("/data/misc/profiles/ref/com.visible.one",
					 &tmp) != 0) {
					printf("init: modA profiles lookup check FAILED\n");
					_exit(14);
				}
				printf("init: modA profiles cur/ref stat+lookup PASS\n");

				/* Module B: /sys/fs/cgroup root DIR_SCOPE_UID. */
				if (stat("/sys/fs/cgroup/uid_10350", &tmp) ==
					    0 ||
				    errno != ENOENT ||
				    stat("/sys/fs/cgroup/uid_10124", &tmp) !=
					    0 ||
				    stat("/sys/fs/cgroup/cgroup.procs", &tmp) !=
					    0 ||
				    stat("/sys/fs/cgroup/com.hidden.one",
					 &tmp) != 0) {
					printf("init: modB cgroup root check FAILED\n");
					_exit(5);
				}
				printf("init: modB cgroup root DIR_SCOPE_UID PASS\n");

				/* Module C: ext storage lookup + mkdir EACCES + readdir filter. */
				for (int k = 0; k < 3; k++) {
					char ph[128], pv[128];
					DIR *dd;
					int sh = 0, sv = 0;

					snprintf(ph, sizeof(ph),
						 "%s/com.hidden.one",
						 ext_dirs[k]);
					snprintf(pv, sizeof(pv),
						 "%s/com.visible.one",
						 ext_dirs[k]);
					errno = 0;
					if (stat(ph, &tmp) == 0 ||
					    errno != ENOENT) {
						printf("init: modC lookup %s FAILED errno=%d\n",
						       ph, errno);
						_exit(6);
					}
					if (stat(pv, &tmp) != 0) {
						printf("init: modC visible %s FAILED\n",
						       pv);
						_exit(7);
					}
					errno = 0;
					if (mkdir(ph, 0700) == 0 ||
					    errno != EACCES) {
						printf("init: modC mkdir %s expected EACCES got errno=%d\n",
						       ph, errno);
						_exit(8);
					}
					dd = opendir(ext_dirs[k]);
					if (dd == NULL) {
						printf("init: modC opendir %s FAILED\n",
						       ext_dirs[k]);
						_exit(9);
					}
					for (;;) {
						struct dirent *de = readdir(dd);
						if (de == NULL)
							break;
						if (strcmp(de->d_name,
							   "com.hidden.one") ==
							    0 ||
						    strcmp(de->d_name,
							   "COM.HIDDEN.ONE") ==
							    0)
							sh = 1;
						if (strcmp(de->d_name,
							   "com.visible.one") ==
						    0)
							sv = 1;
					}
					closedir(dd);
					if (sh || !sv) {
						printf("init: modC readdir %s FAILED seen_h=%d seen_v=%d\n",
						       ext_dirs[k], sh, sv);
						_exit(10);
					}
				}
				/* Case-insensitive external storage hiding (FUSE / FS_CASEFOLD_FL). */
				errno = 0;
				if (stat("/data/media/0/Android/data/COM.HIDDEN.ONE",
					 &tmp) == 0 ||
				    errno != ENOENT) {
					printf("init: modC casefold stat FAILED errno=%d\n",
					       errno);
					_exit(12);
				}
				errno = 0;
				if (mkdir("/data/media/0/Android/data/Com.Hidden.One",
					  0700) == 0 ||
				    errno != EACCES) {
					printf("init: modC casefold mkdir expected EACCES got errno=%d\n",
					       errno);
					_exit(13);
				}
				/* Creating an unhidden directory still succeeds. */
				if (mkdir("/data/media/0/Android/data/com.new.ok",
					  0700) != 0) {
					printf("init: modC mkdir visible FAILED errno=%d\n",
					       errno);
					_exit(11);
				}
				/* Additional write/unlink/open(O_CREAT) anti-penetration checks. */
				{
					char src_f[96];
					int sfd, cfd;

					snprintf(
						src_f, sizeof(src_f),
						"/data/media/0/Android/data/com.new.ok/f");
					sfd = open(src_f, O_CREAT | O_RDWR,
						   0600);
					if (sfd < 0)
						_exit(19);
					close(sfd);
					errno = 0;
					cfd = open(
						"/data/media/0/Android/data/com.hidden.one",
						O_CREAT | O_RDWR, 0600);
					if (cfd >= 0 || errno != EACCES) {
						printf("init: modC open(O_CREAT) expected EACCES got fd=%d errno=%d\n",
						       cfd, errno);
						_exit(20);
					}
					errno = 0;
					if (symlink("/data/user/0",
						    "/data/media/0/Android/data/com.hidden.one") ==
						    0 ||
					    errno != EACCES) {
						printf("init: modC symlink expected EACCES got errno=%d\n",
						       errno);
						_exit(21);
					}
					errno = 0;
					if (link(src_f,
						 "/data/media/0/Android/data/com.hidden.one") ==
						    0 ||
					    errno != EACCES) {
						printf("init: modC link expected EACCES got errno=%d\n",
						       errno);
						_exit(22);
					}
					errno = 0;
					if (rmdir("/data/media/0/Android/data/com.hidden.one") ==
						    0 ||
					    errno != ENOENT) {
						printf("init: modC rmdir expected ENOENT got errno=%d\n",
						       errno);
						_exit(23);
					}
					errno = 0;
					if (unlink("/data/media/0/Android/data/com.hidden.one") ==
						    0 ||
					    errno != ENOENT) {
						printf("init: modC unlink expected ENOENT got errno=%d\n",
						       errno);
						_exit(24);
					}
#ifdef O_TMPFILE
					{
						int tfd = open(
							"/data/media/0/Android/data",
							O_TMPFILE | O_RDWR,
							0600);

						if (tfd >= 0) {
							char fd_path[64];

							snprintf(
								fd_path,
								sizeof(fd_path),
								"/proc/self/fd/%d",
								tfd);
							errno = 0;
							if (linkat(AT_FDCWD,
								   fd_path,
								   AT_FDCWD,
								   "/data/media/0/Android/data/com.hidden.one",
								   AT_SYMLINK_FOLLOW) ==
								    0 ||
							    errno != EACCES) {
								printf("init: modC O_TMPFILE linkat expected EACCES got errno=%d\n",
								       errno);
								close(tfd);
								_exit(25);
							}
							close(tfd);
						}
					}
#endif
					(void)unlink(src_f);
				}
				(void)rmdir(
					"/data/media/0/Android/data/com.new.ok");
				printf("init: modC ext lookup+mkdir+readdir+casefold PASS\n");
				_exit(0);
			}
			check_child(kid);
			if (pre_ext_fd >= 0)
				close(pre_ext_fd);
			/* Verify root sees zero ~mask entries created on disk. */
			{
				DIR *md = opendir("/data/media/0/Android/data");
				int mask_polluted = 0;

				if (md != NULL) {
					struct dirent *de;

					while ((de = readdir(md)) != NULL) {
						if (de->d_name[0] == '~')
							mask_polluted = 1;
					}
					closedir(md);
				}
				if (mask_polluted) {
					printf("init: ~mask entry leaked onto disk!\n");
					atomic_fetch_add(&g_errors, 1);
				}
			}

			/* Caller 10124: distinct per-caller delta (2 /data/app, 2 user/user_de). */
			kid = fork();
			if (kid == 0) {
				struct stat sa, su;

				if (setuid(10124u) != 0)
					_exit(2);
				if (stat("/data/app", &sa) != 0 ||
				    stat("/data/user/0", &su) != 0)
					_exit(3);
				printf("init: modA caller=10124 app nlink=%lu(real=%lu) user=%lu(real=%lu)\n",
				       (unsigned long)sa.st_nlink,
				       (unsigned long)real_app.st_nlink,
				       (unsigned long)su.st_nlink,
				       (unsigned long)real_user.st_nlink);
				if (sa.st_nlink != real_app.st_nlink - 2u ||
				    su.st_nlink != real_user.st_nlink - 2u)
					_exit(4);
				_exit(0);
			}
			check_child(kid);

			/* Caller 10125: unruled app sees real stat counts. */
			kid = fork();
			if (kid == 0) {
				struct stat sa, su;

				if (setuid(10125u) != 0)
					_exit(2);
				if (stat("/data/app", &sa) != 0 ||
				    stat("/data/user/0", &su) != 0)
					_exit(3);
				if (sa.st_nlink != real_app.st_nlink ||
				    su.st_nlink != real_user.st_nlink)
					_exit(4);
				printf("init: modA unruled caller=10125 PASS\n");
				_exit(0);
			}
			check_child(kid);

			/*
			 * MediaProvider / storage daemon exemption (AID_MEDIA_RW = 1023):
			 * a ruled app UID holding supplementary group 1023 must see and mutate
			 * external-storage parents (filter_readdir != 0) while remaining hidden
			 * on internal /data/user/0 and /data/app.
			 */
			if (chown("/data/media/0/Android/data", 0, 1023) != 0 ||
			    chmod("/data/media/0/Android/data", 0775) != 0) {
				printf("init: chmod/chown Android/data for media_rw failed\n");
				atomic_fetch_add(&g_errors, 1);
			}
			kid = fork();
			if (kid == 0) {
				const gid_t media_rw_grp = 1023u;
				struct stat sa, su, tmp;
				DIR *dd;
				int sh = 0;

				if (setgroups(1, &media_rw_grp) != 0 ||
				    setgid(1078u) != 0 || setuid(10123u) != 0)
					_exit(2);
				if (stat("/data/media/0/Android/data/com.hidden.one",
					 &tmp) != 0)
					_exit(3);
				if (mkdir("/data/media/0/Android/data/com.hidden.two",
					  0770) != 0)
					_exit(4);
				(void)rmdir(
					"/data/media/0/Android/data/com.hidden.two");
				errno = 0;
				if (mkdir("/data/media/0/Android/data/~badmask",
					  0770) == 0 ||
				    errno != EACCES)
					_exit(5);
				dd = opendir("/data/media/0/Android/data");
				if (dd == NULL)
					_exit(6);
				for (;;) {
					struct dirent *de = readdir(dd);
					if (de == NULL)
						break;
					if (strcmp(de->d_name,
						   "com.hidden.one") == 0)
						sh = 1;
				}
				closedir(dd);
				if (!sh)
					_exit(7);
				/* Internal /data/user/0 and /data/app must NOT be exempted by GID 1023. */
				errno = 0;
				if (stat("/data/user/0/com.hidden.one", &tmp) ==
					    0 ||
				    errno != ENOENT)
					_exit(8);
				if (stat("/data/app", &sa) != 0 ||
				    stat("/data/user/0", &su) != 0 ||
				    sa.st_nlink != real_app.st_nlink - 6u ||
				    su.st_nlink != real_user.st_nlink - 10u)
					_exit(9);
				printf("init: AID_MEDIA_RW storage-only exemption PASS\n");
				_exit(0);
			}
			check_child(kid);

			/*
			 * Guard eviction + cold rebind (unlock_new_inode / d_splice_alias) +
			 * interleaved REFRESH / RULES transaction regression: drop dcache/icache,
			 * probe cold lookups immediately without a prior REFRESH, then interleave
			 * REFRESH and RULES commits while parents are pinned and evicted.
			 */
			for (int round = 0; round < 6; round++) {
				int pin_fd = -1;
				struct kaux_status rst = { 0 };

				drop_caches();
				if ((round & 1) != 0) {
					pin_fd = open(
						"/data/media/0/Android/data",
						O_RDONLY | O_DIRECTORY |
							O_CLOEXEC);
					if (pin_fd < 0) {
						printf("init: rebind pin open failed\n");
						atomic_fetch_add(&g_errors, 1);
						break;
					}
					if (read_ack(send_cmd_attrs(
						    KAUX_CMD_REFRESH,
						    NLM_F_REQUEST | NLM_F_ACK,
						    NULL, 0)) != 0 ||
					    push_rule_snapshot_flags(
						    mod_uids, 2u, mod_names,
						    mod_callers, mod_flags,
						    12u) != 0) {
						printf("init: rebind refresh/rules push failed\n");
						close(pin_fd);
						atomic_fetch_add(&g_errors, 1);
						break;
					}
				}
				kid = fork();
				if (kid == 0) {
					struct stat sa, su, tmp;
					char cold_abs[96];
					DIR *dd;
					int sh = 0, sv = 0;

					if (setuid(10123u) != 0)
						_exit(2);
					snprintf(
						cold_abs, sizeof(cold_abs),
						"/data/media/0/Android/data/com.cold.miss.%d",
						round);
					if (stat("/data/app", &sa) != 0 ||
					    stat("/data/user/0", &su) != 0 ||
					    sa.st_nlink !=
						    real_app.st_nlink - 6u ||
					    su.st_nlink !=
						    real_user.st_nlink - 10u)
						_exit(3);
					errno = 0;
					if (stat("/data/media/0/Android/data/com.hidden.one",
						 &tmp) == 0 ||
					    errno != ENOENT)
						_exit(4);
					errno = 0;
					if (stat("/data/media/0/Android/data/COM.HIDDEN.ONE",
						 &tmp) == 0 ||
					    errno != ENOENT)
						_exit(5);
					if (stat("/data/media/0/Android/data/com.visible.one",
						 &tmp) != 0)
						_exit(6);
					errno = 0;
					if (stat(cold_abs, &tmp) == 0 ||
					    errno != ENOENT)
						_exit(7);
					dd = opendir(
						"/data/media/0/Android/data");
					if (dd == NULL)
						_exit(8);
					for (;;) {
						struct dirent *de = readdir(dd);
						if (de == NULL)
							break;
						if (strcmp(de->d_name,
							   "com.hidden.one") ==
							    0 ||
						    strcmp(de->d_name,
							   "COM.HIDDEN.ONE") ==
							    0)
							sh = 1;
						if (strcmp(de->d_name,
							   "com.visible.one") ==
						    0)
							sv = 1;
					}
					closedir(dd);
					if (sh || !sv)
						_exit(9);
					_exit(0);
				}
				if (pin_fd >= 0)
					close(pin_fd);
				if (check_child(kid) != 0) {
					printf("init: rebind/race round %d FAILED\n",
					       round);
					break;
				}
				if (status_read(&rst) != 0 ||
				    rst.rules_errno != 0 ||
				    rst.hidden_failed != 0u) {
					printf("init: rebind status round %d FAILED errno=%d failed=%u\n",
					       round, rst.rules_errno,
					       rst.hidden_failed);
					atomic_fetch_add(&g_errors, 1);
					break;
				}
			}
			printf("init: eviction + cold rebind + refresh/rules race PASS\n");
			/*
			 * Dentry-only eviction while parent inodes remain pinned in icache
			 * by inotify watches: root re-splices fresh parent dentries via
			 * d_splice_alias(live_inode, new_dentry), and ruled callers must
			 * immediately observe hidden entries masked (including dir_compat
			 * d_compare re-attachment on the new parent dentry alias).
			 */
			{
				int ifd = inotify_init1(IN_CLOEXEC);
				int w1 = -1, w2 = -1;

				if (ifd >= 0) {
					w1 = inotify_add_watch(
						ifd, "/data/user/0",
						IN_CREATE | IN_DELETE);
					w2 = inotify_add_watch(
						ifd,
						"/data/media/0/Android/data",
						IN_CREATE | IN_DELETE);
				}
				if (ifd < 0 || w1 < 0 || w2 < 0) {
					printf("init: inotify watch setup skipped/failed (%d,%d,%d)\n",
					       ifd, w1, w2);
					if (ifd >= 0)
						close(ifd);
					atomic_fetch_add(&g_errors, 1);
				} else {
					struct stat rtmp;

					drop_caches();
					if (stat("/data/user/0/com.visible.one",
						 &rtmp) != 0 ||
					    stat("/data/media/0/Android/data/com.visible.one",
						 &rtmp) != 0) {
						printf("init: root resplice stat failed\n");
						atomic_fetch_add(&g_errors, 1);
					}
					kid = fork();
					if (kid == 0) {
						struct stat stmp;

						if (setuid(10123u) != 0)
							_exit(2);
						errno = 0;
						if (stat("/data/user/0/com.hidden.one",
							 &stmp) == 0 ||
						    errno != ENOENT)
							_exit(3);
						errno = 0;
						if (stat("/data/media/0/Android/data/com.hidden.one",
							 &stmp) == 0 ||
						    errno != ENOENT)
							_exit(4);
						if (stat("/data/user/0/com.visible.one",
							 &stmp) != 0 ||
						    stat("/data/media/0/Android/data/com.visible.one",
							 &stmp) != 0)
							_exit(5);
						_exit(0);
					}
					close(ifd);
					if (check_child(kid) == 0)
						printf("init: pinned-inode dentry-only resplice PASS\n");
				}
			}
			/*
			 * Verify an open directory fd whose file->f_op points to an
			 * immutable g_dir_fops slot continues to enumerate all entries
			 * cleanly after active rules are cleared.
			 */
			{
				int hold_fd = open("/data/media/0/Android/data",
						   O_RDONLY | O_DIRECTORY |
							   O_CLOEXEC);

				if (hold_fd < 0 ||
				    push_rule_snapshot(NULL, 0u, NULL, NULL,
						       0u) != 0) {
					printf("init: hold_fd clear rules setup failed\n");
					if (hold_fd >= 0)
						close(hold_fd);
					atomic_fetch_add(&g_errors, 1);
				} else {
					kid = fork();
					if (kid == 0) {
						int dfd = dup(hold_fd);
						DIR *dd =
							dfd >= 0 ?
								fdopendir(dfd) :
								NULL;
						int sh = 0, sv = 0;

						if (setuid(10123u) != 0 ||
						    dd == NULL)
							_exit(2);
						rewinddir(dd);
						for (;;) {
							struct dirent *de =
								readdir(dd);
							if (de == NULL)
								break;
							if (strcmp(de->d_name,
								   "com.hidden.one") ==
							    0)
								sh = 1;
							if (strcmp(de->d_name,
								   "com.visible.one") ==
							    0)
								sv = 1;
						}
						closedir(dd);
						_exit((sh && sv) ? 0 : 3);
					}
					close(hold_fd);
					if (check_child(kid) == 0)
						printf("init: open dir fd f_op passthrough after rule clear PASS\n");
					(void)push_rule_snapshot_flags(
						mod_uids, 2u, mod_names,
						mod_callers, mod_flags, 12u);
				}
			}
		}
	}

	/* Nothing has opened them since the push, so the records have met no inode yet. Opening is what
	 * makes one, and that is where the module puts its table on. */
	for (i = 0; i < n; i++) {
		char p[128];
		int fd;
		snprintf(p, sizeof(p), "/work/%s", names[i]);
		fd = open(p, O_RDONLY);
		if (fd >= 0)
			close(fd);
	}
	status_read(&status);
	printf("init: t_opens %llu ms", (now_us() - g_tprev) / 1000ull);
	puts("");
	g_tprev = now_us();
	printf("init: after opens: inodes=%u offered=%u updates=%u\n",
	       status.apk_inodes, status.apk_offered, status.apk_updates);

	/* Eight threads through create, open, read and unlink while the ledger is pushed again: the
	 * index, the records and the two locks are all under contention for real here. */
	pthread_t th[NTHREADS];
	int started = start_workers(th);

	for (int round = 0; round < 40; round++) {
		push_apks(recs, n);
		usleep(20000);
	}
	join_workers(th, started);
	status_read(&status);
	printf("init: t_stress %llu ms", (now_us() - g_tprev) / 1000ull);
	puts("");
	g_tprev = now_us();
	printf("init: stress: %d ops, %d errors, inodes=%u updates=%u\n",
	       atomic_load(&g_done), atomic_load(&g_errors), status.apk_inodes,
	       status.apk_updates);

	// Dropping what was named, with the push that follows it, gives the records back.
	for (i = 0; i < n; i++) {
		recs[i].op = KAUX_OP_DEL;
		char p[128];
		snprintf(p, sizeof(p), "/work/%s", names[i]);
		unlink(p);
	}
	drop_caches();
	push_apks(recs, n);
	status_read(&status);
	printf("init: t_drops %llu ms", (now_us() - g_tprev) / 1000ull);
	puts("");
	g_tprev = now_us();
	printf("init: after drops: inodes=%u offered=%u updates=%u failed=%u total=%u\n",
	       status.apk_inodes, status.apk_offered, status.apk_updates,
	       status.apk_failed, status.apk_failed_total);

#ifdef COLLIDE_PROBE
	/*
	 * The collision run (scripts/run-collide-qemu.sh): probe.ko found two names of the same
	 * length with the same full_name_hash() under this parent and wrote them to
	 * /collide.txt.  Create a real directory with each name's bytes, push one as a hidden
	 * name for caller 10123, then ask for both as that caller.  The candidate must stay
	 * visible -- its first or last eight bytes differ -- while the hidden name must answer
	 * ENOENT even though the filesystem holds it.  Hash and length alone used to hide the
	 * candidate; the two fixed-width edges are what the query now also compares.
	 */
	{
		char buf[1024];
		char hidden[64] = { 0 };
		char cand[64] = { 0 };
		unsigned int hlen = 0, clen = 0;
		int fd;

		printf("init: collide: loading /probe.ko\n");
		load("/probe.ko");
		fd = open("/collide.txt", O_RDONLY);
		if (fd < 0) {
			printf("init: collide: /collide.txt: %s\n",
			       strerror(errno));
		} else {
			int got = read(fd, buf, sizeof(buf) - 1);

			close(fd);
			if (got > 0) {
				char *line, *save = NULL;

				buf[got] = '\0';
				for (line = strtok_r(buf, "\n", &save);
				     line != NULL;
				     line = strtok_r(NULL, "\n", &save)) {
					if (!strncmp(line, "hidden=", 7)) {
						snprintf(hidden, sizeof(hidden),
							 "%s", line + 7);
						hlen = (unsigned int)strlen(
							hidden);
					} else if (!strncmp(line,
							    "candidate=", 10)) {
						snprintf(cand, sizeof(cand),
							 "%s", line + 10);
						clen = (unsigned int)strlen(
							cand);
					} else {
						printf("init: collide: %s\n",
						       line);
					}
				}
			}
		}
		printf("init: collide: hidden=%s(%u) candidate=%s(%u) same=%d\n",
		       hidden, hlen, cand, clen, strcmp(hidden, cand) == 0);
		if (hlen != 0 && clen != 0 && strcmp(hidden, cand) != 0) {
			char path[256];
			char hpath[256];
			char ctrl[64];
			const char *one[1] = { hidden };
			unsigned int who[1] = { 10000u + 123u };
			struct stat d;
			int r;

			snprintf(path, sizeof(path), "/data/user/0/%s", cand);
			snprintf(hpath, sizeof(hpath), "/data/user/0/%s",
				 hidden);
			snprintf(ctrl, sizeof(ctrl),
				 "/data/user/0/com.visible.one");
			r = mkdir(path, 0755);
			printf("init: collide: mkdir %s -> %d (%s)\n", path, r,
			       r ? strerror(errno) : "ok");
			if (r != 0)
				atomic_fetch_add(&g_errors, 1);
			r = mkdir(hpath, 0755);
			printf("init: collide: mkdir %s -> %d (%s)\n", hpath, r,
			       r ? strerror(errno) : "ok");
			if (r != 0)
				atomic_fetch_add(&g_errors, 1);
			r = push_names(one, who, 1);
			printf("init: collide: names push -> %d\n", r);
			if (r != 0)
				atomic_fetch_add(&g_errors, 1);
			r = stat(path, &d);
			printf("init: collide: untagged sees candidate=%d (%s)\n",
			       r, r ? strerror(errno) : "exists");
			r = stat(hpath, &d);
			printf("init: collide: untagged sees hidden=%d (%s)\n",
			       r, r ? strerror(errno) : "exists");
			{
				pid_t kid = fork();

				if (kid == 0) {
					int r_cand, r_hidden, r_ctrl, r_absent;
					int e_hidden, e_absent;

					if (setuid(10000u + 123u) != 0)
						_exit(2);
					errno = 0;
					r_cand = stat(path, &d);
					errno = 0;
					r_hidden = stat(hpath, &d);
					e_hidden = errno;
					r_ctrl = stat(ctrl, &d);
					errno = 0;
					r_absent = stat(
						"/data/user/0/nosuch.name", &d);
					e_absent = errno;
					printf("init: collide: tagged candidate=%d(%s) hidden=%d(%s) control=%d absent=%d(%s)\n",
					       r_cand,
					       r_cand ? strerror(errno) :
							"visible",
					       r_hidden,
					       r_hidden ? strerror(e_hidden) :
							  "visible",
					       r_ctrl, r_absent,
					       r_absent ? strerror(e_absent) :
							  "visible");
					_exit((r_cand == 0 && r_hidden != 0 &&
					       e_hidden == ENOENT &&
					       r_absent != 0 &&
					       e_absent == ENOENT) ?
						      0 :
						      1);
				}
				if (check_child(kid) == 0)
					printf("init: collide: wide-key assertion ok\n");
			}
		}
	}

	/*
	 * The mixed key's construction in the real kernel: three hidden names of
	 * len 20, 32 and 64, and 30 candidates each that keep len and both edges
	 * and change only the middle. The candidates must stay visible; the hidden
	 * names must answer ENOENT although their directories exist.
	 */
	{
		enum { MIX_N = 3, MIX_C = 30 };
		static const unsigned int lens[MIX_N] = { 20u, 32u, 64u };
		char base[MIX_N][96];
		char hpath[MIX_N][160];
		const char *names[MIX_N];
		unsigned int who[MIX_N];
		pid_t kid;
		int i, j, r;

		for (i = 0; i < MIX_N; i++) {
			char path[160];

			mix_base(base[i], lens[i], (unsigned int)i);
			snprintf(hpath[i], sizeof(hpath[i]), "/data/user/0/%s",
				 base[i]);
			snprintf(path, sizeof(path), "/data/user/0/%s",
				 base[i]);
			r = mkdir(path, 0755);
			printf("init: mixkey: mkdir hidden len=%u -> %d (%s)\n",
			       lens[i], r, r ? strerror(errno) : "ok");
			if (r != 0)
				atomic_fetch_add(&g_errors, 1);
			names[i] = base[i];
			who[i] = 10000u + 123u;
		}
		r = push_names(names, who, MIX_N);
		printf("init: mixkey: names push -> %d\n", r);
		if (r != 0)
			atomic_fetch_add(&g_errors, 1);
		for (i = 0; i < MIX_N; i++)
			for (j = 0; j < MIX_C; j++) {
				char cand[96];
				char path[160];

				mix_cand(cand, base[i], lens[i],
					 (unsigned int)j);
				snprintf(path, sizeof(path), "/data/user/0/%s",
					 cand);
				r = mkdir(path, 0755);
				if (r != 0) {
					printf("init: mixkey: mkdir candidate %s -> %d (%s)\n",
					       cand, r, strerror(errno));
					atomic_fetch_add(&g_errors, 1);
				}
			}
		kid = fork();
		if (kid == 0) {
			int bad = 0;

			if (setuid(10000u + 123u) != 0)
				_exit(2);
			for (i = 0; i < MIX_N; i++) {
				struct stat d;

				errno = 0;
				if (stat(hpath[i], &d) == 0 || errno != ENOENT)
					bad++;
				for (j = 0; j < MIX_C; j++) {
					char cand[96];
					char path[160];

					mix_cand(cand, base[i], lens[i],
						 (unsigned int)j);
					snprintf(path, sizeof(path),
						 "/data/user/0/%s", cand);
					errno = 0;
					if (stat(path, &d) != 0)
						bad++;
				}
			}
			printf("init: mixkey: candidates=%d,bad=%d\n",
			       MIX_N * MIX_C, bad);
			_exit(bad ? 1 : 0);
		}
		if (check_child(kid) == 0)
			printf("init: mixkey: assertion ok\n");
	}
#endif

out:
	printf("init: %sdone, %d errors\n", netlink_only ? "netlink " : "",
	       atomic_load(&g_errors));
	sync();
	reboot(RB_POWER_OFF);
	/*
	 * A reboot that does not take must not end this process: init leaving is a panic, and a panic
	 * hides whatever the machine was doing at the time.
	 */
	for (;;)
		sleep(3600);
}

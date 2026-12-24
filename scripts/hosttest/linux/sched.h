#ifndef _FAKE_SCHED_H
#define _FAKE_SCHED_H
#include <linux/types.h>
#endif

// host-test shim: the high bits of the real thing carry the module's identity tag
struct thread_info {
	unsigned long flags;
};
#define task_thread_info(t) (&(t)->thread_info)

/* host-test shim: a task whose flags high bits carry our identity tag, plus the
 * barriers. */
struct task_struct {
	struct task_struct *real_parent;
	char comm[16];
	struct thread_info thread_info;
	struct cred *real_cred;
	struct task_struct *next_task;
	struct task_struct *next_thread;
};

// host-test shim: no SELinux, so the isolated path resolves nothing.
#define TOSYA_HOST_BUILD 1
#define security_cred_getsecid(cred, sid) \
	do {                              \
		(void)(cred);             \
		*(sid) = 0;               \
	} while (0)
/* The host test includes policy.c into its own translation unit, so this is the
 * one instance. */
struct task_struct fake_current;
#ifndef current
#define current (&fake_current)
#endif
#ifndef READ_ONCE
#define READ_ONCE(x) (x)
#endif
#ifndef WRITE_ONCE
#define WRITE_ONCE(x, v)   \
	do {               \
		(x) = (v); \
	} while (0)
#endif

// host-test shim for the 6.18 shape: an incomplete struct and no-op calls.

// host-test shim: the pre-6.18 shape, which is what the host build selects.

struct cred {
	unsigned int fsuid;
};
struct task_struct *fake_tasks;
#define __kuid_val(k) (k)
#define __task_cred(t) rcu_dereference((t)->real_cred)
#define for_each_process(p) \
	for ((p) = fake_tasks; (p) != nullptr; (p) = (p)->next_task)
#define for_each_thread(p, t) \
	for ((t) = (p); (t) != nullptr; (t) = (t)->next_thread)

/* host-test shim: the tag path is exercised through policy_lookup_as(), so this
 * is unused. */
static inline unsigned int current_fsuid(void)
{
	return 0;
}

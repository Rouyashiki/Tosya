// SPDX-License-Identifier: GPL-2.0
/*
 * Host-side unit tests for the module/IKCONFIG conflict matchers:
 *   - conflicting kernel module name exact matching
 *   - conflicting IKCONFIG line matching and bounded multi-line config scan
 */
#include <stdio.h>
#include <string.h>

#include "conflict.h"

static int failures;

static void check(int cond, const char *msg)
{
	if (!cond) {
		fprintf(stderr, "FAIL: %s\n", msg);
		failures++;
	}
}

static void test_module_names(void)
{
	check(tosya_conflict_module_name("fgetpriority"),
	      "exact fgetpriority module matches");
	check(!tosya_conflict_module_name(NULL), "NULL module does not match");
	check(!tosya_conflict_module_name(""), "empty module does not match");
	check(!tosya_conflict_module_name("tosya"),
	      "unrelated module does not match");
	check(!tosya_conflict_module_name("fgetpriority2"),
	      "suffix extension does not match");
	check(!tosya_conflict_module_name("my_fgetpriority"),
	      "prefix extension does not match");
	check(!tosya_conflict_module_name("fgetpriorit"),
	      "truncated name does not match");
}

static void test_config_lines(void)
{
	static const char exact[] = "CONFIG_FGETPRIORITY=y";
	static const char mod[] = "CONFIG_FGETPRIORITY=m";
	static const char comment[] = "# CONFIG_FGETPRIORITY is not set";
	static const char trailing[] = "CONFIG_FGETPRIORITY=y ";
	static const char extra[] = "CONFIG_FGETPRIORITY_EXTRA=y";
	const char *hit = tosya_conflict_scan_config(exact, sizeof(exact) - 1);

	check(hit != NULL && strcmp(hit, exact) == 0,
	      "exact CONFIG_FGETPRIORITY=y matches");
	check(tosya_conflict_scan_config(NULL, 1) == NULL,
	      "NULL line does not match");
	check(tosya_conflict_scan_config("", 0) == NULL,
	      "empty line does not match");
	check(tosya_conflict_scan_config(mod, sizeof(mod) - 1) == NULL,
	      "module config =m does not match");
	check(tosya_conflict_scan_config(comment, sizeof(comment) - 1) == NULL,
	      "disabled comment does not match");
	check(tosya_conflict_scan_config(trailing, sizeof(trailing) - 1) ==
		      NULL,
	      "trailing space does not match");
	check(tosya_conflict_scan_config(extra, sizeof(extra) - 1) == NULL,
	      "different config name does not match");
}

static void test_config_scan(void)
{
	static const char clean[] =
		"# Linux/arm64 6.12.69 Kernel Configuration\n"
		"CONFIG_MODULES=y\n"
		"CONFIG_FGETPRIORITY=m\n"
		"# CONFIG_FGETPRIORITY is not set\n"
		"CONFIG_FGETPRIORITY_TEST=y\n";
	static const char middle[] = "CONFIG_ARM64=y\n"
				     "CONFIG_FGETPRIORITY=y\n"
				     "CONFIG_KALLSYMS=y\n";
	static const char tail_no_nl[] = "CONFIG_ARM64=y\n"
					 "CONFIG_FGETPRIORITY=y";
	static const char crlf[] = "CONFIG_ARM64=y\r\n"
				   "CONFIG_FGETPRIORITY=y\r\n";
	const char *hit;

	check(tosya_conflict_scan_config(NULL, 10) == NULL,
	      "NULL config buffer returns NULL");
	check(tosya_conflict_scan_config(clean, 0) == NULL,
	      "zero-length config buffer returns NULL");
	check(tosya_conflict_scan_config(clean, sizeof(clean) - 1) == NULL,
	      "clean config with =m and comment returns NULL");

	hit = tosya_conflict_scan_config(middle, sizeof(middle) - 1);
	check(hit != NULL && strcmp(hit, "CONFIG_FGETPRIORITY=y") == 0,
	      "middle CONFIG_FGETPRIORITY=y matches");

	hit = tosya_conflict_scan_config(tail_no_nl, sizeof(tail_no_nl) - 1);
	check(hit != NULL && strcmp(hit, "CONFIG_FGETPRIORITY=y") == 0,
	      "final line without trailing newline matches");

	hit = tosya_conflict_scan_config(crlf, sizeof(crlf) - 1);
	check(hit != NULL && strcmp(hit, "CONFIG_FGETPRIORITY=y") == 0,
	      "CRLF-delimited CONFIG_FGETPRIORITY=y matches");
}

int main(void)
{
	test_module_names();
	test_config_lines();
	test_config_scan();
	if (failures) {
		fprintf(stderr, "conflict_test: %d failure(s)\n", failures);
		return 1;
	}
	printf("conflict_test: ok\n");
	return 0;
}

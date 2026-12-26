# kbuild fragment for the tosya module.
#
# Normally driven by CMake (which runs kbuild inside build/kmi/<kmi>/, a directory
# holding only symlinks to this source tree), but a manual build works too:
#   make -C <KDIR> ARCH=arm64 LLVM=1 CROSS_COMPILE=aarch64-linux-gnu- M=$PWD/src modules
#
# CROSS_COMPILE matters for the old trees: they take the target triple from it, and without it
# clang emits bitcode for the host, which the LTO link then refuses.

KDIR ?= /lib/modules/$(shell uname -r)/build

# abspath, not realpath: kbuild is invoked through a symlink staging directory, and
# realpath would resolve it back to the real source directory, writing objects there.
MDIR := $(patsubst %/,%,$(dir $(abspath $(lastword $(MAKEFILE_LIST)))))
ODIR := $(MDIR)
REPO_ROOT := $(patsubst %/,%,$(dir $(realpath $(lastword $(MAKEFILE_LIST)))))/..
VIOLA_SHARED_DIR ?= $(REPO_ROOT)/shared/viola
VIOLA_BUILD_DIR ?= $(REPO_ROOT)/build/viola

# Kernel tree: srctree is the reliable one for a direct make, KDIR for the DDK flow.
KSRC  ?= $(or $(srctree),$(KDIR))
KMI   := $(notdir $(patsubst %/,%,$(KSRC)))

# Old trees (android12-5.10) have a GCC style register-asm atomic_lse.h that clang
# cannot parse. -U on the command line is useless (clang handles -D/-U first, then
# -include, so autoconf.h redefines the macro), hence a compatibility header that is
# -included after autoconf.h and drops the macros -- the module then falls back to
# LL/SC atomics, which is semantically equivalent.
LSE_HDR := $(shell grep -l 'unsigned long x0 asm' $(KSRC)/arch/arm64/include/asm/atomic_lse.h 2>/dev/null)
# The stack pointer is a GCC style global register variable in the same trees, which clang also
# refuses; kmi_compat.h then provides the inline asm helper later kernels use.
SP_REG := $(shell grep -l 'register unsigned long current_stack_pointer' $(KSRC)/arch/arm64/include/asm/stack_pointer.h 2>/dev/null)
# asm/kgdb.h writes its breakpoint with a constraint clang does not accept for that value, and
# The instruction is rewritten with a plain immediate where that constraint is written that way
# (see kmi_compat.h); every tree here has it, and none of them needs the header itself.
KGDB_BRK := $(shell grep -l '"I" (KGDB_COMPILED_DBG_BRK_IMM)' $(KSRC)/arch/arm64/include/asm/kgdb.h 2>/dev/null)
$(info tosya: KMI=$(KMI) lse-workaround=$(if $(LSE_HDR),on,off) sp-register=$(if $(SP_REG),on,off) kgdb-brk=$(if $(KGDB_BRK),on,off) lto-kernel=$(if $(CONFIG_LTO_CLANG),on,off))

ifeq ($(KMI),android17-6.18)
KBUILD_ARGS := M=$(MDIR) MO=$(ODIR)
else
KBUILD_ARGS := M=$(MDIR)
endif

obj-m += tosya.o
tosya-objs := main.o auth.o viola_shared.o viola_libecc.o patch.o conflict.o callsite.o probe.o \
	a64_scan.o inline_alloc.o status.o tag.o hooks.o hooks_asm.o inode_index.o inode_hook.o \
	dir_mask.o dir_index.o dir_guard.o dir_hook.o dir_compat.o policy.o policy_build.o netlink.o

$(obj)/hooks_asm.o: $(obj)/kmi_offsets.h

$(obj)/asm_offsets.s: $(src)/asm_offsets.c FORCE
	$(call if_changed_dep,cc_s_c)

$(obj)/kmi_offsets.h: $(obj)/asm_offsets.s
	$(Q)sed -ne 's/.*->\([A-Za-z0-9_]*\) [$$#]*\([0-9][0-9]*\).*/#define \1 \2/p' $< > $@

clean-files += asm_offsets.s kmi_offsets.h

ifeq ($(strip $(LSE_HDR)$(SP_REG)$(KGDB_BRK)),)
else
ccflags-y += -include $(MDIR)/include/kmi_compat.h
endif
ifneq ($(SP_REG),)
ccflags-y += -DTOSYA_SP_REGISTER
endif
ifneq ($(KGDB_BRK),)
ccflags-y += -DTOSYA_KGDB_BRK
endif
ifneq ($(shell grep -A3 'sched_process_exit,' $(KSRC)/include/trace/events/sched.h 2>/dev/null | grep -c 'bool group_dead'),0)
ccflags-y += -DTOSYA_EXIT_HAS_GROUP_DEAD
endif
ifneq ($(strip $(VIOLA_KMI_ID)),)
ccflags-y += -DVIOLA_KMI_ID=$(VIOLA_KMI_ID) -DVIOLA_BUILD_KMI=$(VIOLA_KMI_ID)
endif
ccflags-y += -I$(MDIR)/include
ccflags-y += -I$(VIOLA_SHARED_DIR) -I$(VIOLA_BUILD_DIR)
ccflags-y += -I$(MDIR)
CFLAGS_viola_shared.o += -std=gnu11
CFLAGS_viola_libecc.o += -std=gnu11 -Oz -I$(VIOLA_SHARED_DIR)/vendor/libecc/include -Wframe-larger-than=4800
ccflags-y += -gz=none
asflags-y += -I$(obj) -I$(MDIR)/include -I$(MDIR)

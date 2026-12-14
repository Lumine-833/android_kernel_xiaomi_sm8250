# SPDX-License-Identifier: GPL-2.0-only
#
# KPM build gate and kernel-structure probes.
# Vendor backports may change these fields independently of
# LINUX_VERSION_CODE, so inspect the actual target headers.
# Included from kernel/Kbuild.

# KPM is built on 3.10+; older kernels compile it out regardless of CONFIG_KPM
# (see KSU_CAN_USE_KPM in kernel_compat.h).
KPM_KERNEL_OK := $(shell test \( $(VERSION) -gt 3 -o \( $(VERSION) -eq 3 -a $(PATCHLEVEL) -ge 10 \) \) ; echo $$?)
ifeq ($(CONFIG_KPM), y)
ifeq ($(KPM_KERNEL_OK), 0)
$(info -- KPM is enabled)
else
$(info -- KPM is disabled: requires Linux 3.10+)
endif
else
$(info -- KPM is disabled)
endif

ksu_netlink_cfg := $(shell sed -n '/struct netlink_kernel_cfg {/,/^};/p' $(srctree)/include/linux/netlink.h)
ifneq ($(findstring cb_mutex,$(ksu_netlink_cfg)),)
ccflags-y += -DKSU_NETLINK_CFG_HAS_CB_MUTEX=1
endif
ifneq ($(findstring compare,$(ksu_netlink_cfg)),)
ccflags-y += -DKSU_NETLINK_CFG_HAS_COMPARE=1
endif
ifneq ($(findstring unbind,$(ksu_netlink_cfg)),)
ccflags-y += -DKSU_NETLINK_CFG_HAS_UNBIND=1
endif

ifeq ($(shell sed -n '/struct vm_operations_struct {/,/^};/p' $(srctree)/include/linux/mm.h | grep -q "name"; echo $$?),0)
ccflags-y += -DKSU_VM_OPS_HAS_NAME=1
endif

ksu_mnt_ns := $(shell sed -n '/struct mnt_namespace {/,/^};/p' $(srctree)/fs/mount.h)
ifneq ($(findstring struct ns_common,$(ksu_mnt_ns)),)
ccflags-y += -DKSU_MNT_NS_HAS_NS=1
endif
ifeq ($(shell sed -n '/struct mnt_namespace {/,/^};/p' $(srctree)/fs/mount.h | grep -Eq '\bmounts\b'; echo $$?),0)
ccflags-y += -DKSU_MNT_NS_HAS_MOUNTS=1
endif
ifeq ($(shell sed -n '/struct mnt_namespace {/,/^};/p' $(srctree)/fs/mount.h | grep -Eq '\bseq\b'; echo $$?),0)
ccflags-y += -DKSU_MNT_NS_HAS_SEQ=1
endif
ifeq ($(shell sed -n '/struct mnt_namespace {/,/^};/p' $(srctree)/fs/mount.h | grep -Eq '\bcount\b'; echo $$?),0)
ccflags-y += -DKSU_MNT_NS_HAS_COUNT=1
endif

ksu_kprobe := $(shell sed -n '/struct kprobe {/,/^};/p' $(srctree)/include/linux/kprobes.h)
ifneq ($(findstring fault_handler,$(ksu_kprobe)),)
ccflags-y += -DKSU_KPROBE_HAS_FAULT_HANDLER=1
endif

ifeq ($(shell grep -q "thread_pid" $(srctree)/include/linux/sched.h; echo $$?),0)
ccflags-y += -DKSU_TASK_HAS_THREAD_PID=1
endif
ifeq ($(shell grep -q "void.*security;" $(srctree)/include/linux/sched.h; echo $$?),0)
ccflags-y += -DKSU_TASK_HAS_SECURITY=1
endif
ifeq ($(shell grep -q "struct seccomp seccomp" $(srctree)/include/linux/sched.h; echo $$?),0)
ccflags-y += -DKSU_TASK_HAS_SECCOMP=1
endif

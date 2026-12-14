// SPDX-License-Identifier: GPL-2.0-only
/*
 * Unity-build manifest for the single KernelSU translation unit.
 *
 * Every header and source below is included into core/init.c, in this order.
 * The .c files are fragments of one translation unit, not standalone objects:
 * never add them to the Makefile on their own. Includes are written relative
 * to kernel/, which Kbuild puts on the include path.
 *
 * Order matters. Declarations must precede their users because there are no
 * forward declarations across fragments.
 */
#ifndef __KSU_H_CORE_UNITY
#define __KSU_H_CORE_UNITY

// selinux includes
#include "avc_ss.h"
#include "objsec.h"
#include "ss/services.h"
#include "ss/symtab.h"
#include "xfrm.h"
#ifndef KSU_COMPAT_USE_SELINUX_STATE
#include "avc.h"
#endif

// uapi
#include "include/uapi/app_profile.h"
#include "include/uapi/feature.h"
#include "include/uapi/selinux.h"
#include "include/uapi/supercall.h"
#include "include/uapi/sulog.h"
#include "include/uapi/manager.h"
#include "include/uapi/extension.h"

// includes
#include "include/arch.h"
#include "include/klog.h"
#include "include/ksu.h"

// kernel compat
#include "kernel_compat.h"
#include "include/util.h"

#include "policy/app_profile.h"
#include "policy/allowlist.h"
#include "policy/feature.h"
#include "policy/uid_policy.h"
#include "manager/apk_sign.h"
#include "manager/manager_identity.h"
#include "manager/throne_tracker.h"
#include "supercall/internal.h"
#include "supercall/supercall.h"
#include "infra/su_mount_ns.h"
#include "infra/file_wrapper.h"
#include "infra/event_queue.h"
#include "feature/adb_root.h"
#include "feature/kernel_umount.h"
#include "feature/selinux_hide.h"
#include "feature/shell_su_adb_only.h"
#include "feature/sucompat.h"
#include "feature/sulog.h"
#include "preinit/preinit.h"
#include "runtime/ksud_boot.h"
#include "runtime/ksud.h"
#include "sulog/event.h"
#include "sulog/fd.h"

#include "selinux/selinux.h"
#include "selinux/sepolicy.h"

#ifdef CONFIG_KSU_DISABLE_32BIT_HOOKS
#undef CONFIG_COMPAT
#endif

// syscall table defs and patcher
#include "hook/syscall_table.h"
#include "hook/vmap_patch.h"

#ifdef CONFIG_KALLSYMS
#include "external/chibihash64.h"
#include "infra/kallsyms.h"
#else
#define find_kernel_symbol_exact(...) ({ 0x0; })
#define ksu_lookup_kernel_symbols(...) ({ -ENOSYS; })
/* Built-in kernels may not have CONFIG_KALLSYMS at all (3.10 devices
 * often ship with it disabled).  Keep the generic symbol-lookup users
 * linkable; the few paths that can work without kallsyms resolve the
 * symbols directly instead (see selinux/rules.c). */
#define kallsyms_lookup_retry(name, ...) ((uintptr_t)0)
#endif

#ifdef CONFIG_ARM64
#include "hook/arm64/branch_patch.h"
#include "hook/arm64/syscall_table_mirror.h"
#include "hook/arm64/tiny_trampoline.h"
#endif

#ifdef CONFIG_KPROBES
#include "hook/kprobes.h"
#endif

#include "feature/avc_audit.h"
#include "sulog/ring.h"
#include "supercall/toolkit.h"

#ifdef CONFIG_KSU_HOSTSREDIRECT
#include "feature/hosts_redirect.h"
#endif

#include "extension/extension.h"
#include "extension/cpu_spoof.h"
#include "extension/umount_paths.h"
#include "extension/dynamic_manager.h"
#ifdef KSU_CAN_USE_KPM
#include "extension/kpm.h"
#include "extension/kpm/kpm.h"
#include "extension/kpm/compact.h"
#include "extension/kpm/super_access.h"
#endif
#include "extension/dynamic_sig_fallback.h"
#include "extension/susfs_extension.h"
#include "extension/version_spoof.h"
#include "feature/uts_spoof.h"
#include "feature/mount_hide.h"
#include "feature/avc_spoof.h"

// unity build
#include "extension/extension.c"
#include "extension/cpu_spoof.c"
#include "extension/umount_paths.c"
#include "extension/dynamic_manager.c"
#ifdef KSU_CAN_USE_KPM
#include "extension/kpm.c"
#include "extension/kpm/kpm.c"
#include "extension/kpm/compact.c"
#include "extension/kpm/super_access.c"
#endif
#include "extension/dynamic_sig_fallback.c"
#include "extension/susfs_extension.c"
#include "extension/version_spoof.c"
#include "feature/avc_spoof.c"
#include "feature/uts_spoof.c"
#include "feature/mount_hide.c"

#include "policy/allowlist.c"
#include "policy/uid_policy.c"
#include "policy/app_profile.c"
#include "policy/feature.c"
#include "manager/apk_sign.c"
#include "manager/pkg_observer.c"
#include "manager/throne_tracker.c"

#include "supercall/perm.c"
#include "supercall/dispatch.c"
#include "supercall/supercall.c"

#include "infra/su_mount_ns.c"
#include "infra/file_wrapper.c"
#include "infra/event_queue.c"

#if LINUX_VERSION_CODE >= KERNEL_VERSION(4, 8, 0) && defined(CONFIG_KALLSYMS_ALL) && defined(CONFIG_MODULES)
#define KSU_CAN_USE_MODULE_BLACKLIST
#include "feature/module_blacklist.h"
#include "feature/module_blacklist.c"
#endif

#ifndef KSU_NO_PREINIT
#include "preinit/runner/runner_xxd.h"
#include "preinit/preinit.c"
#endif

#include "feature/adb_root.c"
#include "feature/kernel_umount.c"
#if defined(CONFIG_ARM64) && defined(CONFIG_KALLSYMS)
#include "feature/selinux_hide_arm64.c"
#endif
#include "feature/selinux_hide.c"
#ifdef CONFIG_KSU_SUSFS
#include "feature/selinux_hide_susfs.c"
#endif
#include "feature/shell_su_adb_only.c"
#include "feature/sucompat.c"
#include "feature/sulog.c"
#include "runtime/boot_event.c"
#include "runtime/ksud_integration.c"

#include "sulog/event.c"
#include "sulog/fd.c"

#include "hook/setuid_hook.c"

#ifdef CONFIG_KSU_LSM_SECURITY_HOOKS
	#if LINUX_VERSION_CODE >= KERNEL_VERSION(6, 8, 0) || defined(LSM_USES_BRANCH_LINK)
	#include "hook/lsm/static.c"
	#elif LINUX_VERSION_CODE >= KERNEL_VERSION(4, 2, 0)
	#include "hook/lsm/list.c"
	#else
	#include "hook/lsm/ultralegacy.c"
	#endif
#else
	#include "hook/lsm/manual.c"
#endif

#include "selinux/selinux.c"
#include "selinux/sepolicy.c"
#include "selinux/rules.c"

#ifdef CONFIG_KSU_TAMPER_SYSCALL_TABLE
#ifdef CONFIG_ARM64
	#include "hook/arm64/syscall_table.c"
#elif defined(CONFIG_ARM)
	#include "hook/arm/syscall_table.c"
#endif
#endif /* CONFIG_KSU_TAMPER_SYSCALL_TABLE */

#ifdef CONFIG_KSU_HACK_ARM64_BRANCH_LINK
#undef syscall_table_sucompat_enable
#undef syscall_table_sucompat_disable
#include "hook/arm64/syscall_table.c"
#include "hook/arm64/branch_link.c"
#endif

#endif // __KSU_H_CORE_UNITY

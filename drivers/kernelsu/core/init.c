// SPDX-License-Identifier: GPL-2.0-only
/*
 * KernelSU entry point.
 *
 * This is the module's only translation unit. core/unity.h includes every
 * .c fragment in build order, core/boot.c registers the features, and
 * core/module.c carries the LKM entry plus the module metadata.
 * See INTERNAL.md for the tree layout and the unity-build rules.
 */

#ifdef MODULE
#ifndef CONFIG_ARM64
#error "LKM is only supported on ARM64!"
#endif

// for OOT builds like on ddk, just enable everything
#ifndef CONFIG_KSU_HEURISTIC_IN_TREE_BUILD
	// #define LSM_USES_BRANCH_LINK 1
	#define CONFIG_KSU_LSM_SECURITY_HOOKS 1
	#define CONFIG_KSU_HACK_ARM64_BRANCH_LINK 1
	#define CONFIG_KSU_FEATURE_ADBROOT 1
	#define CONFIG_KSU_THRONE_TRACKER_ALWAYS_THREADED 1
#endif // CONFIG_KSU_HEURISTIC_IN_TREE_BUILD

// for in-tree, this has to be detected
#ifndef CONFIG_KALLSYMS_ALL
#error "LKM requires KALLSYMS_ALL!"
#endif
#endif // MODULE

#include "include/prelude.h"

#include "unity.h"

#include "boot.c"
#include "module.c"

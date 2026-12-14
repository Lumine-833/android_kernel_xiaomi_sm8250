# SPDX-License-Identifier: GPL-2.0-only
#
# Compiler flags for the single unity translation unit.
# Included from kernel/Kbuild.

CFLAGS_core/init.o += $(call cc-option, -Wno-declaration-after-statement)
CFLAGS_core/init.o += $(call cc-option, -Wno-implicit-function-declaration)
CFLAGS_core/init.o += $(call cc-option, -Wno-missing-prototypes)
CFLAGS_core/init.o += $(call cc-option, -Wno-strict-prototypes)
CFLAGS_core/init.o += $(call cc-option, -Wno-int-conversion)
CFLAGS_core/init.o += $(call cc-option, -Wno-int-to-pointer-cast)
CFLAGS_core/init.o += $(call cc-option, -Wno-pointer-to-int-cast)
CFLAGS_core/init.o += $(call cc-option, -Wno-unused-variable)
CFLAGS_core/init.o += $(call cc-option, -Wno-unused-function)
CFLAGS_core/init.o += $(call cc-option, -Wno-unused-label)
CFLAGS_core/init.o += $(call cc-option, -Wno-format)
CFLAGS_core/init.o += $(call cc-option, -Wno-macro-redefined)
CFLAGS_core/init.o += $(call cc-option, -Wno-incompatible-pointer-types-discards-qualifiers)
CFLAGS_core/init.o += $(call cc-option, -Wno-discarded-qualifiers)
CFLAGS_core/init.o += $(call cc-option, -Wno-deprecated-octal-literals)
CFLAGS_core/init.o += $(call cc-option, -Wno-constant-logical-operand)
CFLAGS_core/init.o += $(call cc-option, -Wno-alloca)

# dont be too strict
CFLAGS_REMOVE_core/init.o += -Werror

# so we can see stack use atleast, as we disable all stack safety here
CFLAGS_core/init.o += $(call cc-option, -Wframe-larger-than=1024)

# to make sure we can use builtins
CFLAGS_REMOVE_core/init.o += -fno-builtin

# Os to O2, we dont care for anything else. O3 vs O2 codegen on hotpath is same.
ifeq ($(CONFIG_CC_OPTIMIZE_FOR_SIZE),y)
CFLAGS_REMOVE_core/init.o += -Oz
CFLAGS_REMOVE_core/init.o += -Os
CFLAGS_core/init.o += -O2
endif

# attempt to enable gnu11 up to gnu2y
# we skip gnu2x here due to its inconsistency
CFLAGS_core/init.o += $(call cc-option, -std=gnu11)
CFLAGS_core/init.o += $(call cc-option, -std=gnu17)
CFLAGS_core/init.o += $(call cc-option, -std=gnu23)
CFLAGS_core/init.o += $(call cc-option, -std=gnu2y)

# always inline atomics
# clang and gcc CAN try to drop a runtime C11 atomics detector
# https://github.com/llvm/llvm-project/blob/main/llvm/test/CodeGen/AArch64/atomic-ops.ll
# however this is problematic to us as those cannot be linked to the kernel (e.g. __aarch64_cas4_acq, __aarch64_cas4_rel)
# so for LKM they just get plain ARMv8.0 atomics, not LSE / LSE2, even when the device is capable of LSE.
ifeq ($(CONFIG_ARM64),y)
CFLAGS_core/init.o += $(call cc-option, -mno-outline-atomics)
endif

# Optional: for LKM users, I recommend users to build it themselves with optimizations.
# you can get optimized codegen especially around atomics.
# hint: decode your own /proc/cpuinfo and check it here https://github.com/llvm/llvm-project/blob/main/llvm/lib/TargetParser/Host.cpp
# comment it out and put your cpu / arch here
# CFLAGS_core/init.o += -mcpu=cortex-a76 -mtune=cortex-a76

ifneq ($(CONFIG_KSU_DEBUG),y)
# strip, remove tracing / profiling
# comment out if proper backtrace is needed
CFLAGS_core/init.o += -g0 -fno-unwind-tables -fno-asynchronous-unwind-tables -fomit-frame-pointer
CFLAGS_core/init.o += $(call cc-option, -momit-leaf-frame-pointer)

# no profiling
CFLAGS_REMOVE_core/init.o += $(CC_FLAGS_FTRACE)
CFLAGS_REMOVE_core/init.o += -pg

# no need for stack init
CFLAGS_REMOVE_core/init.o += -ftrivial-auto-var-init=pattern
CFLAGS_REMOVE_core/init.o += -ftrivial-auto-var-init=zero
CFLAGS_REMOVE_core/init.o += -enable-trivial-auto-var-init-zero-knowing-it-will-be-removed-from-clang

# if cflags can be macro'd, this will be called 'TRUST_ME'
CFLAGS_core/init.o += -fno-stack-protector -fno-stack-check
CFLAGS_REMOVE_core/init.o += -fsanitize=shadow-call-stack
endif # CONFIG_KSU_DEBUG

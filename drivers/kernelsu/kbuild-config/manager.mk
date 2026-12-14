# SPDX-License-Identifier: GPL-2.0-only
#
# Manager package and signature identity compiled into KernelSU.
# Included from kernel/Kbuild.

KSU_PACKAGE_NAME := com.sukisu.nova
KSU_EXPECTED_SIZE := 0x35c
KSU_EXPECTED_HASH := 947ae944f3de4ed4c21a7e4f7953ecf351bfa2b36239da37a34111ad29993eef

$(info -- KernelSU Manager package name: $(KSU_PACKAGE_NAME))
$(info -- KernelSU Manager signature size: $(KSU_EXPECTED_SIZE))
$(info -- KernelSU Manager signature hash: $(KSU_EXPECTED_HASH))

CFLAGS_core/init.o += -DKSU_PACKAGE_NAME=\"$(KSU_PACKAGE_NAME)\"
CFLAGS_core/init.o += -DEXPECTED_SIZE=$(KSU_EXPECTED_SIZE)
CFLAGS_core/init.o += -DEXPECTED_HASH=\"$(KSU_EXPECTED_HASH)\"

# SPDX-License-Identifier: GPL-2.0-only
#
# SUSFS integration banner and version detection.
# Included from kernel/Kbuild.

ifeq ($(shell test -e $(srctree)/fs/susfs.c; echo $$?),0)
$(eval SUSFS_VERSION=$(shell cat $(srctree)/include/linux/susfs.h | grep -E '^#define SUSFS_VERSION' | cut -d' ' -f3 | sed 's/"//g'))
$(info )
$(info -- SUSFS_VERSION: $(SUSFS_VERSION))
else
$(info -- You have not integrated susfs in your kernel yet.)
$(info -- Read: https://gitlab.com/simonpunk/susfs4ksu)
ifeq ($(CONFIG_KSU_SUSFS),y)
$(warning -- CONFIG_KSU_SUSFS is enabled but $(srctree)/fs/susfs.c does not exist, build will fail)
endif
endif

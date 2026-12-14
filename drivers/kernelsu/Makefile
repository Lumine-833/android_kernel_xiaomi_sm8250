# SPDX-License-Identifier: GPL-2.0-only
#
# Thin entry point for manual builds. The module itself (objects, flags,
# version stamping, compat probes) is described in Kbuild, which kbuild
# reads for both in-tree and M= builds.

KDIR := $(KDIR)
MDIR := $(realpath $(dir $(abspath $(lastword $(MAKEFILE_LIST)))))

.PHONY: all clean

all:
	$(MAKE) -C $(KDIR) M=$(MDIR) modules

clean:
	$(MAKE) -C $(KDIR) M=$(MDIR) clean

# Keep a new line here!! Because someone may append config

// SPDX-License-Identifier: GPL-2.0-only
/*
 * Copyright (C) 2026 \xx
 *
 * This file is a downstream extension and NOT affiliated, endorsed by,
 * or maintained by the official KernelSU developers.
 *
 * This program is free software; you can redistribute it and/or modify
 * it under the terms of the GNU General Public License version 2 as
 * published by the Free Software Foundation.
 *
 */

#ifdef CONFIG_KSU_SUSFS
/*
 * SUSFS keeps selinuxfs' transaction_ops->write but replaces the write_op[]
 * table, so KSU's ARM64 callsite hook and its /context, /access handlers never
 * run.  Install the generic transaction wrapper at runtime instead: it filters
 * the request before stock selinux_transaction_write() dispatches into the
 * SUSFS handlers, and it restores avd.seqno=1 for /access.  No security/selinux
 * source edit is needed.
 */
void ksu_susfs_selinux_hide_init(void)
{
	if (unlikely(!ksu_selinux_hide_enabled))
		return;

	ksu_init_hook_transaction_ops_write();
	ksu_init_hook_validatetrans_write();
}
#endif

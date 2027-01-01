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

/**
 *  NOTE: this isnt the fullblown thing like upstream's where we straight up backport
 *  SELinux. This is just questionable to do when we want to support a plethora of
 *  non-standard kernels.
 *
 *  While what we are doing here is kinda improper, for most cases this should be
 *  more than enough.
 *
 *  this will hook the ff:
 *	sel_open_handle_status
 *	selinux_transaction_write
 *	selinux_setprocattr
 *	slow_avc_audit (attempt, not available upstream)
 *
 *  our goal for this one is to be self contained as much as possible
 *  with only one call from ksu's initcall.
 *
 */

// enabled by default
static bool ksu_selinux_hide_enabled __read_mostly = true;

// selinux_setprocattr handler
static __always_inline int ksu_hide_setprocattr_inline(const char *name, void *value, size_t size)
{
	if (unlikely(!ksu_selinux_hide_enabled))
		return 0;

	// only hook when seccomp is enabled
	if (!ksu_is_seccomp_enabled())
		return 0;

	// only appuid
	if (current_uid().val < 10000)
		return 0;

	if (!size)
		return 0;

	if (!name)
		return 0;

	/*
	 * stock selinux_setprocattr() parses the value as a context for every
	 * attribute it knows, not only for "current": exec, fscreate,
	 * keycreate and sockcreate all go through security_context_to_sid().
	 * Restricting the filter to "current" left attr/exec as a binary
	 * existence oracle - writing u:r:ksu:s0 there succeeds (the SID is
	 * cached in tsec->exec_sid) while an unknown type fails with EINVAL.
	 * The filter rewrites nothing unless a hidden type is present, so
	 * ordinary domain transitions are unaffected.
	 */
	char *str = (char *)value;
	if (!str || !str[0])
		return 0;

#ifndef CONFIG_KSU_SUSFS
	/*
	 * A leading newline makes stock selinux_setprocattr() skip context
	 * parsing and reach the sid == 0 abort after prepare_creds().  Paired
	 * attr/current timing probes use that branch as their B payload while
	 * A is an invalid type that goes through security_context_to_sid().
	 * The two stock branches do not have the same cost, so pad the
	 * newline-prefixed branch, which cannot succeed, to keep the pair from
	 * exposing a stable A-slower direction.
	 *
	 * Skip this on the SUSFS inline path: SUSFS owns the setprocattr
	 * dispatch there and this pad is not part of its stock-equivalence
	 * contract.
	 */
	if (str[0] == '\n') {
		udelay(2);
		return 0;
	}
#endif

	if (!ksu_hide_filter(str, size, KSU_HIDE_QUERY_LABEL, true))
		return 0;

	return 0;
}

static __always_inline int ksu_hide_setxattr_inline(const char *name, void *value, size_t size)
{
	if (unlikely(!ksu_selinux_hide_enabled))
		return 0;

	// only hook when seccomp is enabled
	if (!ksu_is_seccomp_enabled())
		return 0;

	// only appuid
	if (current_uid().val < 10000)
		return 0;

	if (!size)
		return 0;

	if (!name)
		return 0;

//	pr_info("%s: name: %s value: %s sz: %u \n", __func__, name, (char *)value, size);
	constexpr char c[] = "security.selinux";
	if (!!memcmp_inline(name, c, sizeof(c)))
		return 0;

	char *str = (char *)value;
	if (!str || !str[0])
		return 0;

	if (!ksu_hide_filter(str, size, KSU_HIDE_QUERY_LABEL, true))
		return 0;

	return 0;
}

/*
 * Compatibility port of upstream #4141 for the thin hook path: keep the saved
 * original callback across retries and failed patches.  Never replace it with
 * our own hook when the slot was already hooked, and only undo the save made
 * by this call if patching the slot fails.
 */
nodiscard static int ksu_hook_selinux_callback(uintptr_t slot_addr, const void *hook, void **orig)
{
	void *cur = READ_ONCE(*(void **)slot_addr);
	bool saved_orig;
	int ret;

	if (cur == hook)
		return 0;

	saved_orig = !READ_ONCE(*orig);
	if (saved_orig)
		WRITE_ONCE(*orig, cur);

	ret = patch_ro_slot(slot_addr, (uintptr_t)hook);
	if (ret && saved_orig)
		WRITE_ONCE(*orig, NULL);

	return ret;
}

// selinux_transaction_write hijack
static ssize_t (*selinux_transaction_write_fn)(struct file *file, const char __user *buf, size_t size, loff_t *pos) __read_mostly = nullptr;
static __nocfi ssize_t ksu_selinux_transaction_write(struct file *file, const char __user *buf, size_t size, loff_t *pos)
{
	bool hidden = false;
	char *kbuf = NULL;
	enum ksu_hide_query_mode mode;
	const char *name = file->f_path.dentry->d_name.name;
	ssize_t (*orig)(struct file *file, const char __user *buf, size_t size, loff_t *pos) =
		READ_ONCE(selinux_transaction_write_fn);

	if (unlikely(!orig))
		return -EINVAL;

	if (unlikely(!ksu_selinux_hide_enabled))
		goto skip_destroy;

	if (!ksu_is_seccomp_enabled())
		goto skip_destroy;

	if (current_uid().val < 10000)
		goto skip_destroy;

	if (!strcmp(name, "context"))
		/* Full label before the first NUL; SUSFS replaces this handler. */
		mode = KSU_HIDE_QUERY_LABEL_STRICT;
	else if (!strcmp(name, "access"))
		mode = KSU_HIDE_QUERY_ACCESS;
	else if (!strcmp(name, "create") || !strcmp(name, "relabel") ||
		 !strcmp(name, "user") || !strcmp(name, "member"))
		mode = KSU_HIDE_QUERY_PAIR;
	else
		goto skip_destroy;

	if (!size || size > SIMPLE_TRANSACTION_LIMIT - 1)
		goto skip_destroy;

	kbuf = kmalloc(size + 1, GFP_KERNEL);
	if (!kbuf)
		goto skip_destroy;

	if (copy_from_user(kbuf, buf, size)) {
		kfree(kbuf);
		kbuf = NULL;
		goto skip_destroy;
	}
	kbuf[size] = '\0';
	hidden = ksu_hide_filter(kbuf, size, mode, true);

	/*
	 * Run the stock write even when the query is hidden: it consumes the
	 * fd transaction and installs the stock error/read state before we
	 * turn the result into the same -EINVAL a stock invalid query returns.
	 * Returning before this call is what the same-fd reuse probe detects.
	 */
	ssize_t ret = orig(file, buf, size, pos);
	if (hidden && ret > 0) {
		struct simple_transaction_argresp *ar = file->private_data;

		if (ar) {
			ar->size = 0;
			ar->data[0] = '\0';
		}
		ret = -EINVAL;
	}

	/*
	 * Keep the cached policy epoch at the initial reload value for non-hidden
	 * access queries too.  DirtySepolicy compares access.seqno with the legacy
	 * initial status counters; a real non-initial epoch (avdSeqNo=5) makes the
	 * fake status page look inconsistent.
	 */
	if (ret > 0 && mode == KSU_HIDE_QUERY_ACCESS) {
		struct simple_transaction_argresp *ar = file->private_data;
		uint32_t avd_allowed, ff, avd_auditallow, avd_auditdeny, avd_seqno, avd_flags;

		if (ar &&
		    sscanf(ar->data, "%x %x %x %x %u %x",
			   &avd_allowed, &ff, &avd_auditallow, &avd_auditdeny,
			   &avd_seqno, &avd_flags) == 6) {
			avd_seqno = 1;
			ar->size = scnprintf(ar->data, SIMPLE_TRANSACTION_LIMIT,
					     "%x %x %x %x %u %x",
					     avd_allowed, ff, avd_auditallow,
					     avd_auditdeny, avd_seqno, avd_flags);
		}
	}

	kfree(kbuf);
	return ret;

skip_destroy:
	kfree(kbuf);
	return orig(file, buf, size, pos);
}

static ssize_t (*sel_write_validatetrans_fn)(struct file *file,
					     const char __user *buf,
					     size_t count, loff_t *pos)
	__read_mostly = nullptr;

/*
 * /validatetrans is a direct write, not a transaction: it parses old, new,
 * class and task, then resolves the three contexts.  It is another context
 * oracle, so call the stock handler first (permission and error behaviour),
 * then turn a recognized hidden transition into the same -EINVAL an absent
 * context produces.  A permission denial stays -EACCES.
 */
static __nocfi ssize_t ksu_sel_write_validatetrans(struct file *file,
						   const char __user *buf,
						   size_t count, loff_t *pos)
{
	ssize_t (*orig)(struct file *file, const char __user *buf,
			size_t count, loff_t *pos) =
		READ_ONCE(sel_write_validatetrans_fn);
	ssize_t ret;
	char *kbuf;
	bool hidden;

	if (unlikely(!orig))
		return -EINVAL;
	ret = orig(file, buf, count, pos);

	if (!ksu_selinux_hide_enabled)
		return ret;

	if (!ksu_is_seccomp_enabled())
		return ret;

	if (current_uid().val < 10000)
		return ret;

	if (!count || count >= PAGE_SIZE)
		return ret;

	kbuf = kmalloc(count + 1, GFP_KERNEL);
	if (!kbuf)
		return ret;

	if (copy_from_user(kbuf, buf, count)) {
		kfree(kbuf);
		return ret;
	}
	kbuf[count] = '\0';
	hidden = ksu_hide_filter(kbuf, count, KSU_HIDE_QUERY_TRANS, true);
	kfree(kbuf);

	if (hidden && (ret > 0 || ret == -EPERM))
		ret = -EINVAL;

	return ret;
}

static void ksu_init_hook_validatetrans_write(void)
{
	struct path path;
	const char *selinux_validatetrans = "/sys/fs/selinux/validatetrans";

	int error = kern_path(selinux_validatetrans, LOOKUP_FOLLOW, &path);
	if (error)
		return;

	if (!path.dentry || !d_inode(path.dentry))
		goto bail_out;

	struct file_operations *fops = (struct file_operations *)d_inode(path.dentry)->i_fop;
	if (!fops || !fops->write)
		goto bail_out;

	int ret = ksu_hook_selinux_callback((uintptr_t)&fops->write,
					    (const void *)ksu_sel_write_validatetrans,
					    (void **)&sel_write_validatetrans_fn);
	pr_info("selinux_hide: validatetrans->write hijack ret: %d\n", ret);

bail_out:
	path_put(&path);
}

static void ksu_init_hook_transaction_ops_write()
{
	struct path path;
	const char *selinux_context = "/sys/fs/selinux/context";

	int error = kern_path(selinux_context, LOOKUP_FOLLOW, &path);
	if (error) {
		pr_info("selinux_hide: kern_path err: %d\n", error);
		return;
	}

	pr_info("selinux_hide: kern_path %s ok!\n", selinux_context);

	if (!path.dentry)
		goto bail_out;

	if (!d_inode(path.dentry))
		goto bail_out;		

	struct file_operations *fops = (struct file_operations *)d_inode(path.dentry)->i_fop;
	if (!fops)
		goto bail_out;

	if (!fops->write)
		goto bail_out;

	pr_info("selinux_hide: found transaction_ops->write at 0x%lx \n", (uintptr_t)fops->write);
	int ret = ksu_hook_selinux_callback((uintptr_t)&fops->write,
					    (const void *)ksu_selinux_transaction_write,
					    (void **)&selinux_transaction_write_fn);
	pr_info("selinux_hide: transaction_ops->write hijack ret: %d\n", ret);

bail_out:
	path_put(&path);
}

// sel_open_handle_status hijack
#if LINUX_VERSION_CODE < KERNEL_VERSION(6, 4, 0) && defined(KSU_COMPAT_HAS_SELINUX_STATE)
extern struct selinux_state selinux_state;
#endif

#ifdef MODULE
/*
 * selinux_kernel_status_page() lost its export on android17 GKI, so the
 * module build cannot reference it directly (modpost: undefined!).  Resolve
 * it through kallsyms on first use and skip the status page spoof when the
 * symbol is unavailable, instead of failing the whole selinux_hide feature.
 */
static ksu_selinux_status_page_fn ksu_selinux_status_page __read_mostly = nullptr;
static bool ksu_selinux_status_page_missing __read_mostly = false;

static __nocfi struct page *ksu_selinux_kernel_status_page(void)
{
	if (!ksu_selinux_status_page) {
		ksu_selinux_status_page = (ksu_selinux_status_page_fn)
			find_kernel_symbol_exact("selinux_kernel_status_page");
		if (!ksu_selinux_status_page && !ksu_selinux_status_page_missing) {
			ksu_selinux_status_page_missing = true;
			pr_warn("selinux_hide: selinux_kernel_status_page not found, status spoof disabled\n");
		}
	}
	if (unlikely(!ksu_selinux_status_page))
		return nullptr;

#if LINUX_VERSION_CODE < KERNEL_VERSION(6, 4, 0) && defined(KSU_COMPAT_HAS_SELINUX_STATE)
	return ksu_selinux_status_page(&selinux_state);
#else
	return ksu_selinux_status_page();
#endif
}
#else
#if LINUX_VERSION_CODE < KERNEL_VERSION(6, 4, 0) && defined(KSU_COMPAT_HAS_SELINUX_STATE)
#define ksu_selinux_kernel_status_page() selinux_kernel_status_page(&selinux_state)
#else
#define ksu_selinux_kernel_status_page() selinux_kernel_status_page()
#endif
#endif

static struct page *ksu_fake_status_page __read_mostly = nullptr;
static int ksu_prepare_fake_status_page()
{
	struct page *real_page = ksu_selinux_kernel_status_page();
	if (!real_page)
		return -ENOMEM;

	// this is the page we present
	struct page *new_page = alloc_page(GFP_KERNEL | __GFP_ZERO);
	if (!new_page)
		return -ENOMEM;

	// we will leak one page but thats fine
	// not a leak when it is used forever :)
	struct selinux_kernel_status *real_status = page_address(real_page);
	struct selinux_kernel_status *fake_status = page_address(new_page);
    
	memcpy(fake_status, real_status, sizeof(*real_status));

	fake_status->enforcing = 1;
#if LINUX_VERSION_CODE >= KERNEL_VERSION(6, 12, 0)
	fake_status->sequence = 4;
	fake_status->policyload = 1;
#else
	fake_status->sequence = 0;
	fake_status->policyload = 0;
#endif

	ksu_fake_status_page = new_page;
    
	pr_info("selinux_hide: ksu_fake_status_page ready! seq=%d\n", fake_status->sequence);
            
	return 0;
}

#ifdef CONFIG_KSU_SUSFS
/*
 * SUSFS owns /status, /context, /access and selinux_setprocattr() in
 * security/selinux.  KSU does not edit those sources: when
 * ksu_selinux_hide_running is set, selinux_hide_susfs.c installs a runtime
 * transaction_ops.write wrapper and a /validatetrans write wrapper.
 *
 * fake_status_initialize_key ABI by version (3.4 - 5.4 ARM64):
 *   >= 4.3 : extern struct static_key_false fake_status_initialize_key;
 *            test with static_branch_unlikely(&fake_status_initialize_key);
 *   <  4.3 : extern bool fake_status_initialize_key;
 *            test with a plain READ_ONCE().
 */
bool ksu_selinux_hide_running __read_mostly = false;
struct page *fake_status __read_mostly = NULL;

#if LINUX_VERSION_CODE >= KERNEL_VERSION(4, 3, 0)
DEFINE_STATIC_KEY_FALSE(fake_status_initialize_key);
#define ksu_fake_status_init_pending()	static_key_enabled(&fake_status_initialize_key.key)
#define ksu_fake_status_init_start()	static_key_enable(&fake_status_initialize_key.key)
#define ksu_fake_status_init_stop()	static_branch_disable(&fake_status_initialize_key)
#else
bool fake_status_initialize_key __read_mostly = false;
#define ksu_fake_status_init_pending()	(READ_ONCE(fake_status_initialize_key))
#define ksu_fake_status_init_start()	WRITE_ONCE(fake_status_initialize_key, true)
#define ksu_fake_status_init_stop()	WRITE_ONCE(fake_status_initialize_key, false)
#endif

void initialize_fake_status(void)
{
	if (fake_status)
		return;

	if (!ksu_prepare_fake_status_page())
		fake_status = ksu_fake_status_page;
}
#endif // CONFIG_KSU_SUSFS

static int (*sel_open_handle_status_fn)(struct inode *inode, struct file *filp) __read_mostly = nullptr;
static __nocfi int ksu_sel_open_handle_status(struct inode *inode, struct file *filp)
{
	int (*orig)(struct inode *inode, struct file *filp) =
		READ_ONCE(sel_open_handle_status_fn);
	int ret;

	if (unlikely(!orig))
		return -EINVAL;
	ret = orig(inode, filp);
	if (ret)
		return ret;

	if (unlikely(!ksu_selinux_hide_enabled))
		return 0;

	if (!ksu_is_seccomp_enabled())
		return 0;

	if (current_uid().val < 10000)
		return 0;

	assume(!!ksu_fake_status_page);
	if (unlikely(!ksu_fake_status_page))
		return 0;

	filp->private_data = ksu_fake_status_page;

	pr_info("selinux_hide: sel_open_handle_status: served fake_page\n");
	return 0;
}

static void ksu_init_hook_sel_handle_status_ops_open()
{
	struct path path;
	const char *selinux_status = "/sys/fs/selinux/status";

	int error = kern_path(selinux_status, LOOKUP_FOLLOW, &path);
	if (error) {
		pr_info("selinux_hide: kern_path err: %d\n", error);
		return;
	}
	
	pr_info("selinux_hide: kern_path %s ok!\n", selinux_status);

	if (!path.dentry)
		goto bail_out;

	if (!d_inode(path.dentry))
		goto bail_out;	

	struct file_operations *fops = (struct file_operations *)d_inode(path.dentry)->i_fop;
	if (!fops)
		goto bail_out;

	if (!fops->open)
		goto bail_out;

	pr_info("selinux_hide: found sel_handle_status_ops->open at 0x%lx\n", (uintptr_t)fops->open);

	int ret = ksu_hook_selinux_callback((uintptr_t)&fops->open,
					    (const void *)ksu_sel_open_handle_status,
					    (void **)&sel_open_handle_status_fn);
	pr_info("selinux_hide: sel_handle_status_ops->open hijack ret: %d\n", ret);

bail_out:
	path_put(&path);
}

// init kthread
static int ksu_selinux_hide_init_thread(void *data)
{
	set_user_nice(current, 19); // low prio

	if (*(volatile bool *)&ksu_vfs_read_hook)
		msleep(1000);

	const char *ksu_domain_args[] = { KERNEL_SU_DOMAIN, NULL };
	ksu_add_shit_to_list(KSU_SEPOLICY_CMD_TYPE, ksu_domain_args);

	const char *ksu_file_args[] = { KERNEL_SU_FILE, NULL };
	ksu_add_shit_to_list(KSU_SEPOLICY_CMD_TYPE, ksu_file_args);

	const char *init_adb_args[] = { "init", "adb_data_file", NULL };
	ksu_add_shit_to_list(KSU_SEPOLICY_CMD_NORMAL_PERM, init_adb_args);

	// we move this to a module instead
	// const char *adbroot_args[] = { "adbroot", NULL };
	// ksu_add_shit_to_list(KSU_SEPOLICY_CMD_TYPE, adbroot_args);

	int tries = 0;
try_again:
	if (!ksu_prepare_fake_status_page())
		goto page_ok;
		
	msleep(1000);
	tries = tries + 1;
	if (tries > 10)
		return 0;

	goto try_again;

page_ok:
#if defined(KSU_HAS_ARM64_SELINUX_HIDE)
#ifdef CONFIG_KSU_SUSFS
	/*
	 * SUSFS still owns fake status.  Reattach the runtime selinuxfs
	 * transaction hook: SUSFS replaces write_op[], not transaction_ops.write,
	 * so this wrapper sees every request before SUSFS' copied handlers.
	 */
	initialize_fake_status();
	if (fake_status) {
		if (ksu_fake_status_init_pending())
			ksu_fake_status_init_stop();
		if (ksu_selinux_hide_enabled)
			ksu_selinux_hide_running = true;
	} else {
		pr_warn("selinux_hide: fake status not ready, SUSFS status spoof disabled\n");
	}
	ksu_susfs_selinux_hide_init();
#else
	init_arm64_selinux_hide();
#endif
#else
	ksu_init_hook_sel_handle_status_ops_open();
	ksu_init_hook_transaction_ops_write();
#endif

#ifndef CONFIG_KSU_SUSFS
	ksu_init_hook_validatetrans_write();
#endif

	// selinux_setprocattr hook init is on lsm.
	
	// feature/avc_audit.h
	ksu_init_slow_avc_audit_hook();

	return 0;
}

static int selinux_hide_feature_get(u64 *value)
{
	*value = ksu_selinux_hide_enabled ? 1 : 0;
	return 0;
}

static int selinux_hide_feature_set(u64 value)
{
	bool enable = value != 0;
	int ret = 0;

	if (enable == ksu_selinux_hide_enabled)
		return 0;

	pr_info("selinux_hide: set to %d\n", enable);

	if (enable)
		ksu_selinux_hide_enabled = true;
	else
		ksu_selinux_hide_enabled = false;

#ifdef CONFIG_KSU_SUSFS
	// kernel-side status/context/access spoof follows this flag
	ksu_selinux_hide_running = ksu_selinux_hide_enabled && !!fake_status;
#endif

	return ret;
}

static const struct ksu_feature_handler selinux_hide_handler = {
	.feature_id = KSU_FEATURE_SELINUX_HIDE,
	.name = "selinux_hide",
	.get_handler = selinux_hide_feature_get,
	.set_handler = selinux_hide_feature_set,
};

void __init ksu_selinux_hide_init()
{
	ksu_selinux_hide_alloc_hazptr_slot();

#ifdef CONFIG_KSU_SUSFS
	// allow selinuxfs.c to lazily build the fake status page on first open
	ksu_fake_status_init_start();
#endif

	// we init this on a kthread
	kthread_run(ksu_selinux_hide_init_thread, NULL, "kthread");

	if (ksu_register_feature_handler(&selinux_hide_handler)) {
		pr_err("Failed to register selinux_hide feature handler\n");
	}
}

void __exit ksu_selinux_hide_exit()
{
#ifdef CONFIG_KSU_SUSFS
	ksu_selinux_hide_running = false;
#endif
	ksu_unregister_feature_handler(KSU_FEATURE_SELINUX_HIDE);
}


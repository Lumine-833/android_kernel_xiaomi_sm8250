#if LINUX_VERSION_CODE >= KERNEL_VERSION(5, 10, 0)
#define SELINUX_POLICY_INSTEAD_SELINUX_SS
#endif

#define ALL NULL

/* Some 3.10/4.4 Android kernels are built with CONFIG_KALLSYMS=n and
 * CONFIG_MODULES=n.  In that case KSU is part of vmlinux, so the SELinux
 * policy entry points can be referenced directly even though they are not
 * EXPORT_SYMBOL()ed.  Only do this for the pre-4.17 signatures. */
#if !defined(CONFIG_KALLSYMS) && !defined(MODULE) && \
    LINUX_VERSION_CODE < KERNEL_VERSION(4, 17, 0)
#define KSU_POLICY_DIRECT_API 1
#else
#define KSU_POLICY_DIRECT_API 0
#endif

#if ((!defined(KSU_COMPAT_USE_SELINUX_STATE)) || LINUX_VERSION_CODE >= KERNEL_VERSION(6, 4, 0))
extern int avc_ss_reset(u32 seqno);
#else
extern int avc_ss_reset(struct selinux_avc *avc, u32 seqno);
#endif
// reset avc cache table, otherwise the new rules will not take effect if already denied
static void reset_avc_cache(u32 seqno)
{
#if ((!defined(KSU_COMPAT_USE_SELINUX_STATE)) || LINUX_VERSION_CODE >= KERNEL_VERSION(6, 4, 0))
	avc_ss_reset(seqno);
	selnl_notify_policyload(seqno);
	selinux_status_update_policyload(seqno);
#else
	struct selinux_avc *avc = selinux_state.avc;
	avc_ss_reset(avc, seqno);
	selnl_notify_policyload(seqno);
	selinux_status_update_policyload(&selinux_state, seqno);
#endif
	selinux_xfrm_notify_policyload();

#ifdef CONFIG_KSU_SUSFS
	// refresh the SID cache after every policy load/update, SUSFS' avc spoof
	// and our setresuid hook both compare against these
	susfs_set_batch_sid();
#endif
}


static int apply_kernelsu_rules_fn(void *ptr)
{
	struct policydb *db = (struct policydb *)ptr;

	ksu_type(db, KERNEL_SU_DOMAIN, "domain");
	ksu_permissive(db, KERNEL_SU_DOMAIN);
	ksu_typeattribute(db, KERNEL_SU_DOMAIN, "mlstrustedsubject");
	ksu_typeattribute(db, KERNEL_SU_DOMAIN, "netdomain");
	ksu_typeattribute(db, KERNEL_SU_DOMAIN, "bluetoothdomain");

	// Create unconstrained file type
	ksu_type(db, KERNEL_SU_FILE, "file_type");
	ksu_typeattribute(db, KERNEL_SU_FILE, "mlstrustedobject");
	ksu_allow(db, "domain", KERNEL_SU_FILE, ALL, ALL);

	// allow all!
	ksu_allow(db, KERNEL_SU_DOMAIN, ALL, ALL, ALL);

	// allow us do any ioctl
	if (db->policyvers >= POLICYDB_VERSION_XPERMS_IOCTL) {
		ksu_allowxperm(db, KERNEL_SU_DOMAIN, ALL, "blk_file", ALL);
		ksu_allowxperm(db, KERNEL_SU_DOMAIN, ALL, "fifo_file", ALL);
		ksu_allowxperm(db, KERNEL_SU_DOMAIN, ALL, "chr_file", ALL);
		ksu_allowxperm(db, KERNEL_SU_DOMAIN, ALL, "file", ALL);
	}

	// our ksud triggered by init
	ksu_allow(db, "init", KERNEL_SU_DOMAIN, ALL, ALL);

	// restored from https://github.com/tiann/KernelSU/pull/3031 
	ksu_allow(db, "init", "adb_data_file", "file", ALL);
	ksu_allow(db, "init", "adb_data_file", "dir", ALL); // #1289

	// copied from Magisk rules
	// suRights
	ksu_allow(db, "servicemanager", KERNEL_SU_DOMAIN, "dir", "search");
	ksu_allow(db, "servicemanager", KERNEL_SU_DOMAIN, "dir", "read");
	ksu_allow(db, "servicemanager", KERNEL_SU_DOMAIN, "file", "open");
	ksu_allow(db, "servicemanager", KERNEL_SU_DOMAIN, "file", "read");
	ksu_allow(db, "servicemanager", KERNEL_SU_DOMAIN, "process", "getattr");
	ksu_allow(db, "domain", KERNEL_SU_DOMAIN, "process", "sigchld");

	// allowLog
	ksu_allow(db, "logd", KERNEL_SU_DOMAIN, "dir", "search");
	ksu_allow(db, "logd", KERNEL_SU_DOMAIN, "file", "read");
	ksu_allow(db, "logd", KERNEL_SU_DOMAIN, "file", "open");
	ksu_allow(db, "logd", KERNEL_SU_DOMAIN, "file", "getattr");

	// dumpsys, send fd
	ksu_allow(db, "domain", KERNEL_SU_DOMAIN, "fd", "use");
	ksu_allow(db, "domain", KERNEL_SU_DOMAIN, "fifo_file", "write");
	ksu_allow(db, "domain", KERNEL_SU_DOMAIN, "fifo_file", "read");
	ksu_allow(db, "domain", KERNEL_SU_DOMAIN, "fifo_file", "open");
	ksu_allow(db, "domain", KERNEL_SU_DOMAIN, "fifo_file", "getattr");

	// use memfd created by su domain
	ksu_allow(db, "domain", KERNEL_SU_DOMAIN, "memfd_file", "execute");
	ksu_allow(db, "domain", KERNEL_SU_DOMAIN, "memfd_file", "getattr");
	ksu_allow(db, "domain", KERNEL_SU_DOMAIN, "memfd_file", "map");
	ksu_allow(db, "domain", KERNEL_SU_DOMAIN, "memfd_file", "read");
	ksu_allow(db, "domain", KERNEL_SU_DOMAIN, "memfd_file", "write");

	// bootctl
	ksu_allow(db, "hwservicemanager", KERNEL_SU_DOMAIN, "dir", "search");
	ksu_allow(db, "hwservicemanager", KERNEL_SU_DOMAIN, "file", "read");
	ksu_allow(db, "hwservicemanager", KERNEL_SU_DOMAIN, "file", "open");
	ksu_allow(db, "hwservicemanager", KERNEL_SU_DOMAIN, "process", "getattr");

	// Allow all binder transactions
	ksu_allow(db, "domain", KERNEL_SU_DOMAIN, "binder", ALL);

	// Let logd get root process attr
	ksu_allow(db, "logd", KERNEL_SU_DOMAIN, "process", "getattr");

	// Allow system server kill su process
	ksu_allow(db, "system_server", KERNEL_SU_DOMAIN, "process", "getpgid");
	ksu_allow(db, "system_server", KERNEL_SU_DOMAIN, "process", "sigkill");

	ksu_allow(db, "domain", KERNEL_SU_DOMAIN, "unix_stream_socket", "read");
	ksu_allow(db, "domain", KERNEL_SU_DOMAIN, "unix_stream_socket", "write");
	ksu_allow(db, "domain", KERNEL_SU_DOMAIN, "unix_stream_socket", "connectto");
	ksu_allow(db, "domain", KERNEL_SU_DOMAIN, "unix_stream_socket", "getopt");
	ksu_allow(db, "domain", KERNEL_SU_DOMAIN, "unix_stream_socket", "getattr");

	return 0;
}

#if LINUX_VERSION_CODE < KERNEL_VERSION(5, 10, 0)


#if defined(KSU_COMPAT_USE_SELINUX_STATE)
typedef int (*ksu_read_policy_fn_t)(struct selinux_state *state, void **data,
				    size_t *len);
typedef int (*ksu_load_policy_fn_t)(struct selinux_state *state, void *data,
				    size_t len);
#else
typedef int (*ksu_read_policy_fn_t)(void **data, size_t *len);
typedef int (*ksu_load_policy_fn_t)(void *data, size_t len);
#endif
typedef int (*ksu_policydb_read_fn_t)(struct policydb *db, void *fp);
typedef int (*ksu_policydb_write_fn_t)(struct policydb *db, void *fp);
typedef void (*ksu_policydb_destroy_fn_t)(struct policydb *db);

static ksu_read_policy_fn_t ksu_read_policy_fn;
static ksu_load_policy_fn_t ksu_load_policy_fn;
static ksu_policydb_read_fn_t ksu_policydb_read_fn;
static ksu_policydb_write_fn_t ksu_policydb_write_fn;
static ksu_policydb_destroy_fn_t ksu_policydb_destroy_fn;
static bool ksu_policy_api_resolved;
static DEFINE_MUTEX(ksu_policy_mutex);

static void ksu_resolve_policy_api(void)
{
	if (ksu_policy_api_resolved)
		return;

	ksu_policy_api_resolved = true;
#if KSU_POLICY_DIRECT_API
	ksu_read_policy_fn = security_read_policy;
	ksu_load_policy_fn = security_load_policy;
	ksu_policydb_read_fn = policydb_read;
	ksu_policydb_write_fn = policydb_write;
	ksu_policydb_destroy_fn = policydb_destroy;
	pr_info("sepolicy: using direct built-in policy API (no kallsyms)\n");
#else
	*(void **)&ksu_read_policy_fn =
		(void *)kallsyms_lookup_retry("security_read_policy");
	*(void **)&ksu_load_policy_fn =
		(void *)kallsyms_lookup_retry("security_load_policy");
	*(void **)&ksu_policydb_read_fn =
		(void *)kallsyms_lookup_retry("policydb_read");
	*(void **)&ksu_policydb_write_fn =
		(void *)kallsyms_lookup_retry("policydb_write");
	*(void **)&ksu_policydb_destroy_fn =
		(void *)kallsyms_lookup_retry("policydb_destroy");

	pr_info("sepolicy: read=%s load=%s read_db=%s write_db=%s destroy_db=%s\n",
		ksu_read_policy_fn ? "found" : "missing",
		ksu_load_policy_fn ? "found" : "missing",
		ksu_policydb_read_fn ? "found" : "missing",
		ksu_policydb_write_fn ? "found" : "missing",
		ksu_policydb_destroy_fn ? "found" : "missing");
#endif
}

/* Optional COW fast path.  When policy_rwlock and latest_granting are
 * reachable we can swap the already-parsed private policydb into the live
 * struct under the write lock instead of doing a full
 * security_load_policy() reload.  On pre-4.17 both symbols are file-static
 * and only visible through kallsyms with KALLSYMS_ALL, so this stays
 * opportunistic and falls back to the official reload path. */
struct ksu_policy_fastpath {
	rwlock_t *lock;
	struct policydb *live;
	u32 *latest_granting;
	bool resolved;
	bool usable;
};

static struct ksu_policy_fastpath ksu_fastpath;

static void ksu_resolve_fastpath(void)
{
	if (ksu_fastpath.resolved)
		return;

#if KSU_POLICY_DIRECT_API
	/* policy_rwlock/latest_granting are still file-static here, and
	 * without kallsyms there is no way to reach them.  Use the official
	 * reload path instead; it is still lock-free outside the kernel's
	 * own policy_rwlock. */
	ksu_fastpath.resolved = true;
	pr_info("sepolicy: cow fastpath=disabled (no kallsyms)\n");
	return;
#elif defined(KSU_COMPAT_USE_SELINUX_STATE)
	if (!selinux_state.ss)
		return;
	ksu_fastpath.lock = &selinux_state.ss->policy_rwlock;
	ksu_fastpath.live = &selinux_state.ss->policydb;
	ksu_fastpath.latest_granting = &selinux_state.ss->latest_granting;
#else
	ksu_fastpath.lock = (rwlock_t *)kallsyms_lookup_retry("policy_rwlock");
	ksu_fastpath.live = (struct policydb *)kallsyms_lookup_retry("policydb");
	ksu_fastpath.latest_granting = (u32 *)kallsyms_lookup_retry("latest_granting");
#endif
	ksu_fastpath.resolved = true;
	ksu_fastpath.usable = ksu_fastpath.lock && ksu_fastpath.live &&
			      ksu_fastpath.latest_granting;

	pr_info("sepolicy: cow fastpath=%s (lock=%s db=%s gen=%s)\n",
		ksu_fastpath.usable ? "enabled" : "disabled",
		ksu_fastpath.lock ? "found" : "missing",
		ksu_fastpath.live ? "found" : "missing",
		ksu_fastpath.latest_granting ? "found" : "missing");
}

static __nocfi int ksu_policy_parse(struct policydb *db, void *buf, size_t len)
{
	struct policy_file fp;
	int ret;

	if (!ksu_policydb_read_fn)
		return -EOPNOTSUPP;

	fp.data = buf;
	fp.len = len;

	ret = ksu_policydb_read_fn(db, &fp);
	if (ret)
		return ret;

	/* policydb_read() does not record the image size; keep it so the next
	 * write can size its buffer from it. */
	db->len = len;
	return 0;
}

static __nocfi void ksu_policy_destroy(struct policydb *db)
{
	if (db && ksu_policydb_destroy_fn)
		ksu_policydb_destroy_fn(db);
}

static void ksu_policy_free(struct policydb *db)
{
	if (!db)
		return;
	ksu_policy_destroy(db);
	kfree(db);
}

/* Take a copy of the live policy through the kernel's own reader.  It takes
 * policy_rwlock internally and returns a vmalloc_user() buffer, so we do not
 * need to resolve (or even know about) the file-static policy_rwlock.
 *
 * @generation_out is sampled just before the read; the COW swap compares it
 * under the write lock and aborts if another policy load slipped in. */
static __nocfi int ksu_policy_read_live(struct policydb **db_out, size_t *len_out,
				u32 *generation_out)
{
	void *buf = NULL;
	size_t len = 0;
	struct policydb *db;
	int ret;

	ksu_resolve_policy_api();
	if (!ksu_read_policy_fn || !ksu_policydb_read_fn ||
	    !ksu_policydb_write_fn || !ksu_policydb_destroy_fn)
		return -EOPNOTSUPP;

	ksu_resolve_fastpath();
	if (generation_out)
		*generation_out = ksu_fastpath.usable ?
			READ_ONCE(*ksu_fastpath.latest_granting) : 0;

#if defined(KSU_COMPAT_USE_SELINUX_STATE)
	ret = ksu_read_policy_fn(&selinux_state, &buf, &len);
#else
	ret = ksu_read_policy_fn(&buf, &len);
#endif
	if (ret) {
		pr_err("sepolicy: security_read_policy failed: %d\n", ret);
		vfree(buf);
		return ret;
	}

	if (!buf || !len) {
		vfree(buf);
		return -EINVAL;
	}

	db = kzalloc(sizeof(*db), GFP_KERNEL);
	if (!db) {
		vfree(buf);
		return -ENOMEM;
	}

	ret = ksu_policy_parse(db, buf, len);
	vfree(buf);
	if (ret) {
		pr_err("sepolicy: failed to parse live policy: %d\n", ret);
		kfree(db);
		return ret;
	}

	*db_out = db;
	*len_out = len;
	return 0;
}

#define KSU_POLICY_MAX_IMAGE (32U * 1024U * 1024U)

#ifdef KSU_COMPAT_POLICY_WRITE_BOUNDS
#define KSU_POLICY_OVERFLOW_GUARD 0U
#else
/* 3.10/4.4 put_entry() has no fp->len check: an undersized write goes past
 * the buffer before returning.  Keep a tail so the first attempt can be
 * detected and retried without corrupting anything. */
#define KSU_POLICY_OVERFLOW_GUARD (16U * 1024U * 1024U)
#endif

static void ksu_policy_fixup_config(struct policydb *db, void *data, size_t len)
{
#if defined(POLICYDB_CONFIG_ANDROID_NETLINK_ROUTE) || defined(POLICYDB_CONFIG_ANDROID_NETLINK_GETNEIGH)
	/* magic(4) + string-len(4) + string(8) + policyvers(4) */
	static const size_t config_off = 20;
	u32 *config;

	if (len < config_off + sizeof(u32))
		return;

	config = (u32 *)((char *)data + config_off);
#ifdef POLICYDB_CONFIG_ANDROID_NETLINK_ROUTE
	if (db->android_netlink_route)
		*config |= POLICYDB_CONFIG_ANDROID_NETLINK_ROUTE;
#endif
#ifdef POLICYDB_CONFIG_ANDROID_NETLINK_GETNEIGH
	if (db->android_netlink_getneigh)
		*config |= POLICYDB_CONFIG_ANDROID_NETLINK_GETNEIGH;
#endif
#else
	(void)db;
	(void)data;
	(void)len;
#endif
}

static __nocfi int ksu_policy_write_to(struct policydb *db, void *buf, size_t cap,
			       size_t *used_len, size_t *overflow)
{
	struct policy_file fp;
	int ret;

	fp.data = buf;
	fp.len = cap;
	*overflow = 0;

	if (!ksu_policydb_write_fn)
		return -EOPNOTSUPP;

	ret = ksu_policydb_write_fn(db, &fp);
	if (ret) {
#ifdef KSU_COMPAT_POLICY_WRITE_BOUNDS
		/* put_entry() rejects the write when the buffer is too small.
		 * Treat that as a size failure and let the caller retry with a
		 * larger buffer. */
		if (ret == -EINVAL)
			return -EOVERFLOW;
#endif
		return ret;
	}

	/* Only kernels without the put_entry() bounds check get here with an
	 * overflowed buffer; fp.len has wrapped to a huge value. */
	if (fp.len > cap) {
		*overflow = (size_t)0 - fp.len;
		return -EOVERFLOW;
	}

	*used_len = cap - fp.len;
	ksu_policy_fixup_config(db, buf, *used_len);
	return 0;
}

/* Serialize @db into a fresh vmalloc buffer.  @base_len is the size of the
 * policy the db was parsed from, @growth is an upper estimate for the rules
 * just added.  On kernels with put_entry() bounds checking a too-small
 * buffer is detected and retried; on 3.10/4.4 the guard tail absorbs the
 * first overflow and fp.len tells us the exact required size. */
static int ksu_policy_serialize(struct policydb *db, size_t base_len,
				size_t growth, void **buf_out, size_t *len_out)
{
	size_t cap;
	int attempt;
	int ret;

	ksu_resolve_policy_api();
	if (!base_len)
		base_len = db->len;
	if (!base_len)
		return -EINVAL;

	cap = base_len + growth + (1U * 1024U * 1024U);
	if (cap < base_len)
		return -EOVERFLOW;

	for (attempt = 0; attempt < 5; attempt++) {
		void *buf;
		size_t used = 0;
		size_t overflow = 0;
		size_t alloc;

		if (cap > KSU_POLICY_MAX_IMAGE)
			cap = KSU_POLICY_MAX_IMAGE;

		alloc = cap + KSU_POLICY_OVERFLOW_GUARD;
		if (alloc < cap)
			return -EOVERFLOW;

		buf = vmalloc(alloc);
		if (!buf)
			return -ENOMEM;

		ret = ksu_policy_write_to(db, buf, cap, &used, &overflow);
		if (!ret) {
			*buf_out = buf;
			*len_out = used;
			return 0;
		}

		vfree(buf);
		if (ret != -EOVERFLOW)
			return ret;

		if (overflow) {
			size_t needed = cap + overflow;

			/* Do not retry a size beyond our hard limit.  The
			 * overflow write stayed inside the guard tail. */
			if (needed > KSU_POLICY_MAX_IMAGE)
				return -EOVERFLOW;
			cap = needed + (1U * 1024U * 1024U);
		} else {
			if (cap >= KSU_POLICY_MAX_IMAGE)
				return -EOVERFLOW;
			cap *= 2;
		}
	}

	pr_err("sepolicy: couldn't serialize policy within %u bytes\n",
	       KSU_POLICY_MAX_IMAGE);
	return -EOVERFLOW;
}

static void ksu_policy_refresh_after_kernel_reload(void)
{
#ifdef CONFIG_KSU_SUSFS
	/* security_load_policy() already reset the AVC and bumped the
	 * generation; only the cached SIDs need refreshing here. */
	susfs_set_batch_sid();
#endif
}

#define KSU_POLICY_INSTALL_FAST 1

/* Atomically replace the live policydb with @db.  All allocations happened in
 * the private copy, so this only copies the struct and bumps the generation
 * while holding policy_rwlock for writing.  The old tables are freed after the
 * lock is dropped.  No CPU pinning, no preempt hack, no stop_machine(). */
static int ksu_policy_try_fast_swap(struct policydb *db, u32 generation)
{
	struct policydb old;
	unsigned long flags;
	u32 seq;

	ksu_resolve_fastpath();
	if (!ksu_fastpath.usable)
		return -EOPNOTSUPP;

	write_lock_irqsave(ksu_fastpath.lock, flags);
	if (READ_ONCE(*ksu_fastpath.latest_granting) != generation) {
		write_unlock_irqrestore(ksu_fastpath.lock, flags);
		return -EAGAIN;
	}

	old = *ksu_fastpath.live;
	*ksu_fastpath.live = *db;
	seq = generation + 1;
	WRITE_ONCE(*ksu_fastpath.latest_granting, seq);
	write_unlock_irqrestore(ksu_fastpath.lock, flags);

	smp_mb();
	ksu_policy_destroy(&old);
	reset_avc_cache(seq);
	return 0;
}

/* Publish the private policy.  First try the COW swap when the kernel exposes
 * policy_rwlock; otherwise hand the serialized image to the kernel's own
 * security_load_policy().  This function owns @db on every path. */
static __nocfi int ksu_policy_publish(struct policydb *db, size_t base_len,
			      size_t growth, u32 generation)
{
	void *buf = NULL;
	size_t len = 0;
	int ret;

	ksu_resolve_policy_api();
	ret = ksu_policy_serialize(db, base_len, growth, &buf, &len);
	if (ret) {
		ksu_policy_free(db);
		return ret;
	}

	/* security_read_policy() sizes its next buffer from policydb.len.  The
	 * COW path never goes through security_load_policy(), so set it to the
	 * exact serialized size here. */
	db->len = len;

	ret = ksu_policy_try_fast_swap(db, generation);
	if (!ret) {
		vfree(buf);
		/* Inner tables now belong to the live policydb. */
		kfree(db);
		pr_info("sepolicy: installed via COW fastpath, seq=%u\n",
			generation + 1);
		return KSU_POLICY_INSTALL_FAST;
	}
	if (ret != -EOPNOTSUPP) {
		vfree(buf);
		ksu_policy_free(db);
		if (ret == -EAGAIN)
			pr_warn("sepolicy: live policy changed while patching\n");
		else
			pr_err("sepolicy: COW swap failed: %d\n", ret);
		return ret;
	}

	if (!ksu_load_policy_fn) {
		vfree(buf);
		ksu_policy_free(db);
		return -EOPNOTSUPP;
	}

#if defined(KSU_COMPAT_USE_SELINUX_STATE)
	ret = ksu_load_policy_fn(&selinux_state, buf, len);
#else
	ret = ksu_load_policy_fn(buf, len);
#endif
	vfree(buf);
	ksu_policy_free(db);

	if (ret) {
		pr_err("sepolicy: security_load_policy failed: %d\n", ret);
		return ret;
	}

	ksu_policy_refresh_after_kernel_reload();
	return 0;
}

#endif // < 5.10

void apply_kernelsu_rules(void)
{
#if LINUX_VERSION_CODE >= KERNEL_VERSION(5, 10, 0)
	struct policydb *db;
	struct selinux_policy *pol, *old_pol;
#endif

	if (!getenforce()) {
		pr_info("SELinux permissive or disabled, apply rules!\n");
	}

#if LINUX_VERSION_CODE >= KERNEL_VERSION(5, 10, 0)
	mutex_lock(&selinux_state.policy_mutex);
	old_pol = rcu_dereference_protected(selinux_state.policy, lockdep_is_held(&selinux_state.policy_mutex));
	pol = ksu_dup_sepolicy(old_pol);
	if (IS_ERR(pol)) {
		pr_err("failed to dup selinux_policy: %ld\n", PTR_ERR(pol));
		goto out_unlock;
	}
	db = &pol->policydb;

	apply_kernelsu_rules_fn((void *)db);

	if (ksu_update_sepolicy_len(db, &old_pol->policydb)) {
		ksu_destroy_sepolicy(pol);
		goto out_unlock;
	}

	pol->latest_granting = old_pol->latest_granting + 1;
	rcu_assign_pointer(selinux_state.policy, pol);
	synchronize_rcu();
	ksu_destroy_sepolicy(old_pol);

	reset_avc_cache(pol->latest_granting);
out_unlock:
	mutex_unlock(&selinux_state.policy_mutex);
#else
	struct policydb *next;
	size_t orig_len = 0;
	u32 generation = 0;
	int ret;

	/* Build a private copy from the kernel's own policy reader and patch it
	 * outside any lock.  COW fastpath swaps it in when policy_rwlock is
	 * reachable; otherwise security_load_policy() installs it. */
	mutex_lock(&ksu_policy_mutex);
	ret = ksu_policy_read_live(&next, &orig_len, &generation);
	if (ret) {
		mutex_unlock(&ksu_policy_mutex);
		pr_err("sepolicy: cannot read policy: %d\n", ret);
		return;
	}

	apply_kernelsu_rules_fn(next);

	ret = ksu_policy_publish(next, orig_len, 8U * 1024U * 1024U,
				 generation);
	if (ret < 0)
		pr_err("sepolicy: failed to install policy: %d\n", ret);
	else if (ret == KSU_POLICY_INSTALL_FAST)
		pr_info("sepolicy: applied rules through COW fastpath\n");

	mutex_unlock(&ksu_policy_mutex);
#endif
}

#define KSU_SEPOLICY_MAX_BATCH_SIZE (8U * 1024U * 1024U)
#define KSU_SEPOLICY_MAX_COMMANDS 65536U
#define KSU_SEPOLICY_MAX_ARGS 5

struct sepol_data {
	u32 cmd;
	u32 subcmd;
};

struct sepol_batch_cursor {
	const u8 *cur;
	const u8 *end;
};

static size_t sepol_remaining(const struct sepol_batch_cursor *cursor)
{
	return (size_t)(cursor->end - cursor->cur);
}

static int sepol_read_cmd_header(struct sepol_batch_cursor *cursor, struct sepol_data *header)
{
	if (sepol_remaining(cursor) < sizeof(*header)) {
		return -EINVAL;
	}

	memcpy(header, cursor->cur, sizeof(*header));
	cursor->cur += sizeof(*header);

	return 0;
}

static int sepol_read_string(struct sepol_batch_cursor *cursor, const char **out)
{
	u32 len;
	const char *str;

	if (sepol_remaining(cursor) < sizeof(len)) {
		return -EINVAL;
	}

	memcpy(&len, cursor->cur, sizeof(len));
	cursor->cur += sizeof(len);

	if (len >= sepol_remaining(cursor)) {
		return -EINVAL;
	}

	str = (const char *)cursor->cur;
	if (memchr(str, '\0', len) != NULL || str[len] != '\0') {
		return -EINVAL;
	}

	cursor->cur += len + 1;
	if (len == 0) {
		*out = ALL;
		return 0;
	}

	*out = str;
	return 0;
}

static int sepol_require_not_all(const char *value, const char *name)
{
	if (value != ALL) {
		return 0;
	}

	pr_err("sepol: %s cannot be ALL.\n", name);
	return -EINVAL;
}

static int sepol_expected_argc(u32 cmd)
{
	switch (cmd) {
	case KSU_SEPOLICY_CMD_NORMAL_PERM:
		return 4;
	case KSU_SEPOLICY_CMD_XPERM:
		return 5;
	case KSU_SEPOLICY_CMD_TYPE_STATE:
		return 1;
	case KSU_SEPOLICY_CMD_TYPE:
	case KSU_SEPOLICY_CMD_TYPE_ATTR:
		return 2;
	case KSU_SEPOLICY_CMD_ATTR:
		return 1;
	case KSU_SEPOLICY_CMD_TYPE_TRANSITION:
		return 5;
	case KSU_SEPOLICY_CMD_TYPE_CHANGE:
		return 4;
	case KSU_SEPOLICY_CMD_GENFSCON:
		return 3;
	default:
		return -EINVAL;
	}
}

static int apply_one_sepolicy_cmd(struct policydb *db, const struct sepol_data *header, const char **args)
{
	bool success = false;
	int ret;

	switch (header->cmd) {
	case KSU_SEPOLICY_CMD_NORMAL_PERM:
		if (header->subcmd == KSU_SEPOLICY_SUBCMD_NORMAL_PERM_ALLOW) {
			success = ksu_allow(db, args[0], args[1], args[2], args[3]);
		} else if (header->subcmd == KSU_SEPOLICY_SUBCMD_NORMAL_PERM_DENY) {
			success = ksu_deny(db, args[0], args[1], args[2], args[3]);
		} else if (header->subcmd == KSU_SEPOLICY_SUBCMD_NORMAL_PERM_AUDITALLOW) {
			success = ksu_auditallow(db, args[0], args[1], args[2], args[3]);
		} else if (header->subcmd == KSU_SEPOLICY_SUBCMD_NORMAL_PERM_DONTAUDIT) {
			success = ksu_dontaudit(db, args[0], args[1], args[2], args[3]);
		} else {
			pr_err("sepol: unknown subcmd: %d\n", header->subcmd);
		}
		return success ? 0 : -EINVAL;

	case KSU_SEPOLICY_CMD_XPERM:
		ret = sepol_require_not_all(args[3], "operation");
		if (ret < 0) {
			return ret;
		}
		ret = sepol_require_not_all(args[4], "perm_set");
		if (ret < 0) {
			return ret;
		}

		if (header->subcmd == KSU_SEPOLICY_SUBCMD_XPERM_ALLOW) {
			success = ksu_allowxperm(db, args[0], args[1], args[2], args[4]);
		} else if (header->subcmd == KSU_SEPOLICY_SUBCMD_XPERM_AUDITALLOW) {
			success = ksu_auditallowxperm(db, args[0], args[1], args[2], args[4]);
		} else if (header->subcmd == KSU_SEPOLICY_SUBCMD_XPERM_DONTAUDIT) {
			success = ksu_dontauditxperm(db, args[0], args[1], args[2], args[4]);
		} else {
			pr_err("sepol: unknown subcmd: %d\n", header->subcmd);
		}
		return success ? 0 : -EINVAL;

	case KSU_SEPOLICY_CMD_TYPE_STATE:
		ret = sepol_require_not_all(args[0], "type");
		if (ret < 0) {
			return ret;
		}

		if (header->subcmd == KSU_SEPOLICY_SUBCMD_TYPE_STATE_PERMISSIVE) {
			success = ksu_permissive(db, args[0]);
		} else if (header->subcmd == KSU_SEPOLICY_SUBCMD_TYPE_STATE_ENFORCE) {
			success = ksu_enforce(db, args[0]);
		} else {
			pr_err("sepol: unknown subcmd: %d\n", header->subcmd);
		}
		return success ? 0 : -EINVAL;

	case KSU_SEPOLICY_CMD_TYPE:
	case KSU_SEPOLICY_CMD_TYPE_ATTR:
		ret = sepol_require_not_all(args[0], "type");
		if (ret < 0) {
			return ret;
		}
		ret = sepol_require_not_all(args[1], "attribute");
		if (ret < 0) {
			return ret;
		}

		if (header->cmd == KSU_SEPOLICY_CMD_TYPE) {
			success = ksu_type(db, args[0], args[1]);
		} else {
			success = ksu_typeattribute(db, args[0], args[1]);
		}
		if (!success) {
			pr_err("sepol: %d failed.\n", header->cmd);
			return -EINVAL;
		}
		return 0;

	case KSU_SEPOLICY_CMD_ATTR:
		ret = sepol_require_not_all(args[0], "attribute");
		if (ret < 0) {
			return ret;
		}

		if (!ksu_attribute(db, args[0])) {
			pr_err("sepol: %d failed.\n", header->cmd);
			return -EINVAL;
		}
		return 0;

	case KSU_SEPOLICY_CMD_TYPE_TRANSITION: {
		const char *object = ALL;

		ret = sepol_require_not_all(args[0], "src");
		if (ret < 0) {
			return ret;
		}
		ret = sepol_require_not_all(args[1], "tgt");
		if (ret < 0) {
			return ret;
		}
		ret = sepol_require_not_all(args[2], "cls");
		if (ret < 0) {
			return ret;
		}
		ret = sepol_require_not_all(args[3], "default_type");
		if (ret < 0) {
			return ret;
		}

		object = args[4];

		success = ksu_type_transition(db, args[0], args[1], args[2], args[3], object);
		return success ? 0 : -EINVAL;
	}

	case KSU_SEPOLICY_CMD_TYPE_CHANGE:
		ret = sepol_require_not_all(args[0], "src");
		if (ret < 0) {
			return ret;
		}
		ret = sepol_require_not_all(args[1], "tgt");
		if (ret < 0) {
			return ret;
		}
		ret = sepol_require_not_all(args[2], "cls");
		if (ret < 0) {
			return ret;
		}
		ret = sepol_require_not_all(args[3], "default_type");
		if (ret < 0) {
			return ret;
		}

		if (header->subcmd == KSU_SEPOLICY_SUBCMD_TYPE_CHANGE_CHANGE) {
			success = ksu_type_change(db, args[0], args[1], args[2], args[3]);
		} else if (header->subcmd == KSU_SEPOLICY_SUBCMD_TYPE_CHANGE_MEMBER) {
			success = ksu_type_member(db, args[0], args[1], args[2], args[3]);
		} else {
			pr_err("sepol: unknown subcmd: %d\n", header->subcmd);
		}
		return success ? 0 : -EINVAL;

	case KSU_SEPOLICY_CMD_GENFSCON:
		ret = sepol_require_not_all(args[0], "name");
		if (ret < 0) {
			return ret;
		}
		ret = sepol_require_not_all(args[1], "path");
		if (ret < 0) {
			return ret;
		}
		ret = sepol_require_not_all(args[2], "context");
		if (ret < 0) {
			return ret;
		}

		if (!ksu_genfscon(db, args[0], args[1], args[2])) {
			pr_err("sepol: %d failed.\n", header->cmd);
			return -EINVAL;
		}
		return 0;

	default:
		pr_err("sepol: unknown cmd: %d\n", header->cmd);
		return -EINVAL;
	}
}

#if LINUX_VERSION_CODE >= KERNEL_VERSION(5, 10, 0)
int handle_sepolicy(void __user *user_data, u64 data_len)
{
	struct selinux_policy *pol, *old_pol;
	struct policydb *db;
	struct sepol_batch_cursor cursor;
	u8 *payload;
	int ret;
	int success_cmd_count;
	u32 cmd_index;

	if (!user_data || !data_len) {
		return -EINVAL;
	}

	if (data_len > KSU_SEPOLICY_MAX_BATCH_SIZE) {
		return -E2BIG;
	}

	payload = kvmalloc((size_t)data_len, GFP_KERNEL);
	if (!payload) {
		return -ENOMEM;
	}

	if (copy_from_user(payload, user_data, (size_t)data_len)) {
		ret = -EFAULT;
		goto out_free;
	}

	if (!getenforce()) {
		pr_info("SELinux permissive or disabled when handle policy!\n");
	}

	mutex_lock(&selinux_state.policy_mutex);

	old_pol = rcu_dereference_protected(selinux_state.policy, lockdep_is_held(&selinux_state.policy_mutex));
	pol = ksu_dup_sepolicy(old_pol);
	if (IS_ERR(pol)) {
		ret = PTR_ERR(pol);
		pr_err("ksu_dup_sepolicy err: %d\n", ret);
		goto out_unlock;
	}
	db = &pol->policydb;

	cursor.cur = payload;
	cursor.end = payload + (size_t)data_len;

	ret = 0;
	success_cmd_count = 0;
	cmd_index = 0;
	while (cursor.cur < cursor.end) {
		struct sepol_data header;
		const char *args[KSU_SEPOLICY_MAX_ARGS] = { 0 };
		int expected_argc;
		u32 arg_index;

		ret = sepol_read_cmd_header(&cursor, &header);
		if (ret < 0) {
			pr_err("sepol: failed to read cmd header #%u.\n", cmd_index);
			goto out_drop_new_policy;
		}

		expected_argc = sepol_expected_argc(header.cmd);
		if (expected_argc < 0 || expected_argc > KSU_SEPOLICY_MAX_ARGS) {
			ret = -EINVAL;
			pr_err("sepol: invalid cmd header #%u.\n", cmd_index);
			goto out_drop_new_policy;
		}

		for (arg_index = 0; arg_index < (u32)expected_argc; arg_index++) {
			ret = sepol_read_string(&cursor, &args[arg_index]);
			if (ret < 0) {
				pr_err("sepol: failed to read cmd #%u arg #%u.\n", cmd_index, arg_index);
				goto out_drop_new_policy;
			}
		}

		ret = apply_one_sepolicy_cmd(db, &header, args);
		if (ret < 0) {
			pr_err("sepol: cmd #%u failed, cmd=%u subcmd=%u.\n", cmd_index, header.cmd, header.subcmd);
		} else {
			success_cmd_count++;
			ksu_add_shit_to_list(header.cmd, args);
		}
		cmd_index++;
	}

	ret = ksu_update_sepolicy_len(db, &old_pol->policydb);
	if (ret)
		goto out_drop_new_policy;

	pol->latest_granting = old_pol->latest_granting + 1;
	rcu_assign_pointer(selinux_state.policy, pol);
	synchronize_rcu();
	ksu_destroy_sepolicy(old_pol);

	reset_avc_cache(pol->latest_granting);
	ret = success_cmd_count;
	goto out_unlock;

out_drop_new_policy:
	ksu_destroy_sepolicy(pol);
out_unlock:
	mutex_unlock(&selinux_state.policy_mutex);
out_free:
	kvfree(payload);

	return ret;
}
#else

static int ksu_apply_sepolicy_batch(struct policydb *db, const u8 *payload,
				    u64 data_len, int *success_cmd_count)
{
	struct sepol_batch_cursor cursor;
	int ret = 0;
	int success = 0;
	u32 cmd_index = 0;

	cursor.cur = payload;
	cursor.end = payload + (size_t)data_len;

	while (cursor.cur < cursor.end) {
		struct sepol_data header;
		const char *args[KSU_SEPOLICY_MAX_ARGS] = { 0 };
		int expected_argc;
		u32 arg_index;

		if (cmd_index >= KSU_SEPOLICY_MAX_COMMANDS) {
			pr_err("sepol: batch exceeds %u commands.\n",
			       KSU_SEPOLICY_MAX_COMMANDS);
			return -E2BIG;
		}

		ret = sepol_read_cmd_header(&cursor, &header);
		if (ret < 0) {
			pr_err("sepol: failed to read cmd header #%u.\n", cmd_index);
			return ret;
		}

		expected_argc = sepol_expected_argc(header.cmd);
		if (expected_argc < 0 || expected_argc > KSU_SEPOLICY_MAX_ARGS) {
			pr_err("sepol: invalid cmd header #%u.\n", cmd_index);
			return -EINVAL;
		}

		for (arg_index = 0; arg_index < (u32)expected_argc; arg_index++) {
			ret = sepol_read_string(&cursor, &args[arg_index]);
			if (ret < 0) {
				pr_err("sepol: failed to read cmd #%u arg #%u.\n",
				       cmd_index, arg_index);
				return ret;
			}
		}

		ret = apply_one_sepolicy_cmd(db, &header, args);
		if (ret < 0) {
			pr_err("sepol: cmd #%u failed, cmd=%u subcmd=%u.\n",
			       cmd_index, header.cmd, header.subcmd);
		} else {
			success++;
			ksu_add_shit_to_list(header.cmd, args);
		}

		cmd_index++;
	}

	*success_cmd_count = success;
	return 0;
}

int handle_sepolicy(void __user *user_data, u64 data_len)
{
	u8 *payload;
	struct policydb *next;
	size_t orig_len = 0;
	u32 generation = 0;
	int success_cmd_count = 0;
	int ret;

	if (!user_data || !data_len)
		return -EINVAL;

	if (data_len > KSU_SEPOLICY_MAX_BATCH_SIZE)
		return -E2BIG;

	payload = kvmalloc((size_t)data_len, GFP_KERNEL);
	if (!payload)
		return -ENOMEM;

	if (copy_from_user(payload, user_data, (size_t)data_len)) {
		ret = -EFAULT;
		goto out_free;
	}

	if (!getenforce())
		pr_info("SELinux permissive or disabled when handle policy!\n");

	mutex_lock(&ksu_policy_mutex);
	ret = ksu_policy_read_live(&next, &orig_len, &generation);
	if (ret) {
		pr_err("sepolicy: cannot read policy: %d\n", ret);
		goto out_unlock;
	}

	ret = ksu_apply_sepolicy_batch(next, payload, data_len,
				       &success_cmd_count);
	if (ret) {
		ksu_policy_free(next);
		goto out_unlock;
	}

	ret = ksu_policy_publish(next, orig_len,
				 (size_t)data_len * 4U + 8U * 1024U * 1024U,
				 generation);
	if (ret < 0) {
		pr_err("sepolicy: failed to install policy: %d\n", ret);
		goto out_unlock;
	}
	if (ret == KSU_POLICY_INSTALL_FAST)
		pr_info("sepolicy: batch applied through COW fastpath\n");

	ret = success_cmd_count;

out_unlock:
	mutex_unlock(&ksu_policy_mutex);
out_free:
	kvfree(payload);
	return ret;
}
#endif

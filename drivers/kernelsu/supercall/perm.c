#include <linux/types.h>

#include "supercall/internal.h"
#include "manager/manager_identity.h"
#include "policy/allowlist.h"
#include "util.h"
#include "objsec.h"

bool only_manager(void)
{
	return is_manager();
}

bool only_root(void)
{
	return current_uid().val == 0;
}

#if defined(KSU_COMPAT_HAS_SELINUX_STATE)
extern struct selinux_state selinux_state;
#endif

/* Older objsec.h has no current_sid(); mirror selinux/selinux.c's fallback. */
static inline u32 ksu_current_sid(void)
{
#ifdef KSU_COMPAT_HAS_CURRENT_SID
	return current_sid();
#else
	const struct cred *cred = current_cred();
#if LINUX_VERSION_CODE < KERNEL_VERSION(6, 18, 0)
	const struct task_security_struct *tsec = selinux_cred(cred);
#else
	const struct cred_security_struct *tsec = selinux_cred(cred);
#endif

	return tsec ? tsec->sid : 0;
#endif
}

bool require_load_policy_perm(void)
{
	u32 sid = ksu_current_sid();

	/* Unknown subject SID must not pass a security check. */
	if (!sid)
		return false;

	return ksu_avc_has_perm_compat(sid, SECINITSID_SECURITY,
				       SECCLASS_SECURITY, SECURITY__LOAD_POLICY,
				       NULL) == 0;
}

bool manager_or_root(void)
{
	return current_uid().val == 0 || is_manager();
}

bool always_allow(void)
{
	return true;
}

bool allowed_for_su(void)
{
	return is_manager() || ksu_is_allow_uid_for_current(current_uid().val);

}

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

// selinux_hide's list, hand-rolled hazard pointers via C11 atomics

#ifndef __KSU_H_SELINUX_HIDE
#define __KSU_H_SELINUX_HIDE

void ksu_selinux_hide_init();
void ksu_selinux_hide_exit();
#ifdef CONFIG_KSU_SUSFS
void ksu_susfs_selinux_hide_init(void);
#endif

/*
 * selinux_kernel_status_page() is not EXPORT_SYMBOL()ed on GKI.  Keep the
 * calling convention in one place so the built-in and module paths agree.
 */
struct page;
#if LINUX_VERSION_CODE < KERNEL_VERSION(6, 4, 0) && defined(KSU_COMPAT_HAS_SELINUX_STATE)
struct selinux_state;
typedef struct page *(*ksu_selinux_status_page_fn)(struct selinux_state *state);
#else
typedef struct page *(*ksu_selinux_status_page_fn)(void);
#endif

static int sepol_expected_argc(u32 cmd);

// flex array
struct ksu_hide_buf {
	size_t len;
	char data[];
} __attribute__((aligned(sizeof(size_t))));

// types
// :type1:\0:type2:\0:type3:\0
static struct ksu_hide_buf *ksu_hide_type_list __read_mostly = nullptr;

// rules
// :src1:\0:tgt1:\0:src2:\0:tgt2:\0:src3:\0:tgt3:\0
static struct ksu_hide_buf *ksu_hide_rule_list __read_mostly = nullptr;

static DEFINE_MUTEX(selinux_hide_list_mutex);

static struct ksu_hide_buf *__percpu *ksu_selinux_hide_hazptr_slot __read_mostly = nullptr;

static inline void ksu_selinux_hide_alloc_hazptr_slot(void)
{
	ksu_selinux_hide_hazptr_slot = alloc_percpu(struct ksu_hide_buf *);

	// asshole assert nofail.
	if (!ksu_selinux_hide_hazptr_slot) {
		__builtin_trap();
		__builtin_unreachable();
	}

	unsigned int cpu;
	for_each_possible_cpu(cpu) {
		struct ksu_hide_buf **slot = per_cpu_ptr(ksu_selinux_hide_hazptr_slot, cpu);
		pr_info("selinux_hide: hazptr_slot: 0x%lx cpu: %u \n", (uintptr_t)slot, cpu );
	}
}

// NOTE: can ret null on uninitialized state
static inline struct ksu_hide_buf *ksu_selinux_hide_get_buf(struct ksu_hide_buf **g_buf)
{
	// reader has to pin its own slot
	preempt_disable();
	struct ksu_hide_buf **slot = this_cpu_ptr(ksu_selinux_hide_hazptr_slot);
	struct ksu_hide_buf *buf;

check_buf:
	buf = __atomic_load_n(g_buf, __ATOMIC_ACQUIRE);
	__atomic_store_n(slot, buf, __ATOMIC_RELEASE);

	if (buf != __atomic_load_n(g_buf, __ATOMIC_ACQUIRE))
		goto check_buf;

	return buf;
}

static inline void ksu_selinux_hide_put_buf(struct ksu_hide_buf **unused)
{
	struct ksu_hide_buf **slot = this_cpu_ptr(ksu_selinux_hide_hazptr_slot);
	__atomic_store_n(slot, NULL, __ATOMIC_RELEASE);
	
	preempt_enable();
}

static inline void ksu_selinux_hide_hazptr_free(struct ksu_hide_buf *old_ptr)
{
	if (!old_ptr)
		return;

	// acquire it on ALL cpus!
	// only free it once ALL slots say that their slot no longer contains old ptr
	unsigned int cpu;
	for_each_possible_cpu(cpu) {
		struct ksu_hide_buf **slot = per_cpu_ptr(ksu_selinux_hide_hazptr_slot, cpu);
		while (__atomic_load_n(slot, __ATOMIC_ACQUIRE) == old_ptr)
			cpu_relax();
	}

	kfree(old_ptr);
}

static noinline void ksu_add_shit_to_list(u32 cmd, const char *args[])
{
	if (!args || !args[0])
		return;

	guarded_mutex_lock(&selinux_hide_list_mutex);

	int argc = sepol_expected_argc(cmd);

	if (cmd == KSU_SEPOLICY_CMD_TYPE || cmd == KSU_SEPOLICY_CMD_TYPE_ATTR || cmd == KSU_SEPOLICY_CMD_TYPE_STATE || cmd == KSU_SEPOLICY_CMD_ATTR) {
		
		const char *name = args[0];
		size_t needed_len = strlen(name) + 3; // :type:\0

		if (!ksu_hide_type_list)
			goto skip_type_dup_check;

		// anti duplicate
		size_t offset = 0;
		while (ksu_hide_type_list->len > offset) {
			const char *current_type = ksu_hide_type_list->data + offset;

			char tmp_buf[64];
			snprintf(tmp_buf, sizeof(tmp_buf), ":%s:", name);

			if (!strcmp(current_type, tmp_buf))
				return;

			offset = offset + strlen(current_type) + 1;
		}

	skip_type_dup_check:;
		size_t old_len = (ksu_hide_type_list) ? ksu_hide_type_list->len : 0;
		size_t new_total_len = old_len + needed_len;

		struct ksu_hide_buf *new_ptr = kmalloc(sizeof(*new_ptr) + new_total_len, GFP_KERNEL | __GFP_NOFAIL);
		new_ptr->len = new_total_len;

		if (ksu_hide_type_list && old_len > 0)
			memcpy(new_ptr->data, ksu_hide_type_list->data, old_len);

		char *w_ptr = new_ptr->data + old_len;
		sprintf(w_ptr, ":%s:", name);

		struct ksu_hide_buf *old_ptr = __atomic_exchange_n(&ksu_hide_type_list, new_ptr, __ATOMIC_ACQ_REL);
		ksu_selinux_hide_hazptr_free(old_ptr);

		pr_info("selinux_hide: tracking type: %s\n", w_ptr);


	} else if (argc >= 2) {

		if (!args[1])
			return;

		const char *src = args[0];
		const char *tgt = args[1];

		size_t src_needed = strlen(src) + 3; // :src:\0
		size_t tgt_needed = strlen(tgt) + 3; // :tgt:\0
		size_t needed_len = src_needed + tgt_needed;

		if (!ksu_hide_rule_list)
			goto skip_rule_dup_check;

		// anti duplicate
		size_t offset = 0;
		while (ksu_hide_rule_list->len > offset) {
			const char *src_chk = ksu_hide_rule_list->data + offset;
			size_t src_sz = strlen(src_chk) + 1; // for \0

			const char *tgt_chk = src_chk + src_sz;
			size_t tgt_sz = strlen(tgt_chk) + 1; // for \0

			char src_buf[64], tgt_buf[64];
			snprintf(src_buf, sizeof(src_buf), ":%s:", src);
			snprintf(tgt_buf, sizeof(tgt_buf), ":%s:", tgt);

			if (!strcmp(src_chk, src_buf) && !strcmp(tgt_chk, tgt_buf))
				return;

			offset = offset + src_sz + tgt_sz;
		}

	skip_rule_dup_check:;
		size_t old_len = (ksu_hide_rule_list) ? ksu_hide_rule_list->len : 0;
		size_t new_total_len = old_len + needed_len;

		struct ksu_hide_buf *new_ptr = kmalloc(sizeof(*new_ptr) + new_total_len, GFP_KERNEL | __GFP_NOFAIL);
		new_ptr->len = new_total_len;

		if (ksu_hide_rule_list && old_len > 0)
			memcpy(new_ptr->data, ksu_hide_rule_list->data, old_len);

		char *w_ptr_src = new_ptr->data + old_len;
		sprintf(w_ptr_src, ":%s:", src);

		char *w_ptr_tgt = w_ptr_src + strlen(w_ptr_src) + 1;
		sprintf(w_ptr_tgt, ":%s:", tgt);

		struct ksu_hide_buf *old_ptr = __atomic_exchange_n(&ksu_hide_rule_list, new_ptr, __ATOMIC_ACQ_REL);
		ksu_selinux_hide_hazptr_free(old_ptr);

		pr_info("selinux_hide: tracking rule: %s %s\n", w_ptr_src, w_ptr_tgt);

	}

	return;
}

/*
 * The stock selinuxfs parsers are very narrow:
 *
 *   /context  security_context_to_sid(state, buf, size) parses the first
 *             NUL-terminated context string and ignores anything behind it.
 *   /access   sscanf(buf, "%s %s %hu", ...) consumes exactly source, target
 *             and class and ignores every trailing token.
 *
 * Matching raw buffers like the old helper did made those ignored bytes
 * observable: a hidden token in an access tail or behind a context NUL was
 * rejected where stock accepts it.  Keep the same token boundaries here and
 * poison the hidden token's type name in place instead of returning an early
 * error.  The stock handler then fails with its own -EINVAL after the
 * transaction has already been consumed, exactly like a stock invalid query.
 */
enum ksu_hide_query_mode {
	KSU_HIDE_QUERY_LABEL,
	KSU_HIDE_QUERY_ACCESS,
	KSU_HIDE_QUERY_PAIR,
	KSU_HIDE_QUERY_TRANS,
	/*
	 * Full label scan for the transaction_ops write wrapper.  Unlike
	 * KSU_HIDE_QUERY_LABEL it is never downgraded to the first whitespace
	 * token by CONFIG_KSU_SUSFS, because SUSFS parses the whole context
	 * string up to its first NUL.
	 */
	KSU_HIDE_QUERY_LABEL_STRICT,
};

struct ksu_hide_token {
	const char *start;
	size_t len;
};

static __always_inline bool ksu_hide_is_space(char ch)
{
	return ch == ' ' || ch == '\t' || ch == '\n' || ch == '\v' ||
	       ch == '\f' || ch == '\r';
}

/* Mirror sscanf("%s") / the context parser: skip leading space, stop at
 * whitespace or NUL.  The bytes after that boundary are not part of the
 * parser's input and must never influence the decision.
 */
static __always_inline bool ksu_hide_next_token(const char *str, size_t limit,
						size_t *cursor,
						struct ksu_hide_token *token)
{
	size_t pos = *cursor;

	while (pos < limit && ksu_hide_is_space(str[pos]))
		pos++;

	if (pos >= limit || str[pos] == '\0')
		return false;

	token->start = str + pos;
	while (pos < limit && str[pos] != '\0' && !ksu_hide_is_space(str[pos]))
		pos++;

	token->len = (size_t)((str + pos) - token->start);
	*cursor = pos;
	return token->len > 0;
}

/*
 * Fixed-work substring search.
 *
 * The old helper used strnstr(): a hidden label matched early and then ran a
 * second strnstr() to locate the token again before poisoning it, while an
 * equally long unknown label paid for two full scans and no copy.  That is
 * the "ksu_types timing with invalid types" oracle measured through
 * /proc/self/attr/current: below 5.10 there is no in-kernel policy snapshot
 * served to app UIDs, so this filter is the only thing standing between the
 * caller and security_context_to_sid().
 *
 * Scan every window and never stop at the first hit.  The accumulator is a
 * plain OR, so the inner loop has no data dependent exit, and the hit offset
 * is recorded with a conditional select.  The work now depends on the token
 * and entry lengths only, not on whether or where the entry matches.
 */
static __always_inline size_t ksu_hide_find(const struct ksu_hide_token *token,
					    const char *entry, size_t entry_len)
{
	const unsigned char *s = (const unsigned char *)token->start;
	const unsigned char *p = (const unsigned char *)entry;
	size_t found = (size_t)-1;
	size_t windows;
	size_t i, j;

	if (!entry_len || token->len < entry_len)
		return found;

	windows = token->len - entry_len + 1;
	for (i = 0; i < windows; i++) {
		unsigned int acc = 0;

		for (j = 0; j < entry_len; j++)
			acc |= (unsigned int)(s[i + j] ^ p[j]);

		/* conditional select, not a data dependent branch */
		found = acc ? found : i;
	}

	return found;
}

/*
 * Rewrite a matched type name in place so the stock parser reaches the same
 * unknown-type failure as the timing probe's equal-length control: :ksu: is
 * turned into :inv: and :ksu_file: into :inv_file:.  Other hidden type names
 * get the first character replaced with a valid letter.
 *
 * The replacement is built in a local buffer first and the store loop runs on
 * every call, including misses, where it copies the bytes onto themselves.  A
 * hit therefore issues exactly the same stores as a miss and only the stored
 * value differs.  Callers that pass poison == true always hand us a writable
 * token (setprocattr value, setxattr value, selinuxfs transaction buffer).
 */
static __always_inline void ksu_hide_rewrite(struct ksu_hide_token *token,
					     size_t off, const char *entry,
					     size_t entry_len)
{
	size_t name_len = entry_len - 2;
	char name[64];
	char *dst = (char *)token->start;
	const char *src = dst;
	size_t i;

	if (name_len > sizeof(name))
		return;

	/* Same work for every entry: copy the candidate name out first. */
	for (i = 0; i < name_len; i++)
		name[i] = entry[i + 1];

#ifdef CONFIG_KSU_SUSFS
	/*
	 * Keep the pre-timing-fix poison target on the SUSFS inline-hook path.
	 * The SUSFS parser has its own copy of string_to_context_struct(), and
	 * a policy-defined "inv" type would turn the poisoned context into a
	 * valid one there.  The old "_su"/"_su_file" spelling is deliberately
	 * not a legal SELinux type and is guaranteed to fail stock parsing.
	 */
	name[0] = '_';
	if (name_len > 1)
		name[1] = '_';
#else
	if (name_len == sizeof("ksu") - 1 &&
	    !memcmp(name, "ksu", sizeof("ksu") - 1))
		memcpy(name, "inv", sizeof("inv") - 1);
	else if (name_len == sizeof("ksu_file") - 1 &&
		 !memcmp(name, "ksu_file", sizeof("ksu_file") - 1))
		memcpy(name, "inv_file", sizeof("inv_file") - 1);
	else
		name[0] = name[0] == 'x' ? 'q' : 'x';
#endif

	if (off != (size_t)-1 && off + 1 + name_len <= token->len) {
		dst = (char *)token->start + off + 1;
		src = name;
	} else if (name_len > token->len) {
		/* the self-copy must stay inside the token */
		name_len = token->len;
	}

	for (i = 0; i < name_len; i++)
		dst[i] = src[i];
}

static __always_inline bool ksu_hide_type_filter(struct ksu_hide_token *token,
						 bool poison)
{
	struct ksu_hide_buf *type_buf __cleanup(ksu_selinux_hide_put_buf) =
		ksu_selinux_hide_get_buf(&ksu_hide_type_list);
	const char *hit_entry = nullptr;
	size_t hit_len = 0;
	size_t hit_off = (size_t)-1;
	size_t offset = 0;

	if (unlikely(!type_buf))
		return false;

	while (offset < type_buf->len) {
		const char *entry = type_buf->data + offset;
		size_t entry_len = strlen(entry);
		size_t off = ksu_hide_find(token, entry, entry_len);

		if (off != (size_t)-1 && !hit_entry) {
			hit_entry = entry;
			hit_len = entry_len;
			hit_off = off;
		}

		offset += entry_len + 1;
	}

	if (poison)
		/*
		 * On a miss keep the store loop identical to the :ksu: hit:
		 * the timing probe's candidate is :ksu: and its control is an
		 * equally long unknown type, so both must issue the same
		 * number of stores.
		 */
		ksu_hide_rewrite(token, hit_off,
				 hit_entry ? hit_entry : ":ksu:",
				 hit_entry ? hit_len : sizeof(":ksu:") - 1);

	return !!hit_entry;
}

static __always_inline bool ksu_hide_rule_filter(struct ksu_hide_token *src,
						 struct ksu_hide_token *tgt,
						 bool poison)
{
	struct ksu_hide_buf *rule_buf __cleanup(ksu_selinux_hide_put_buf) =
		ksu_selinux_hide_get_buf(&ksu_hide_rule_list);
	const char *hit_entry = nullptr;
	size_t hit_len = 0;
	size_t hit_off = (size_t)-1;
	size_t offset = 0;
	bool hit = false;

	if (unlikely(!rule_buf))
		return false;

	while (offset < rule_buf->len) {
		const char *src_rule = rule_buf->data + offset;
		size_t src_sz = strlen(src_rule);
		const char *tgt_rule = src_rule + src_sz + 1;
		size_t tgt_sz = strlen(tgt_rule);
		size_t src_off = ksu_hide_find(src, src_rule, src_sz);
		size_t tgt_off = ksu_hide_find(tgt, tgt_rule, tgt_sz);

		if (src_off != (size_t)-1 && tgt_off != (size_t)-1 && !hit) {
			hit = true;
			hit_off = src_off;
			hit_entry = src_rule;
			hit_len = src_sz;
		}

		offset += src_sz + 1 + tgt_sz + 1;
	}

	if (poison)
		ksu_hide_rewrite(src, hit_off,
				 hit_entry ? hit_entry : ":ksu:",
				 hit_entry ? hit_len : sizeof(":ksu:") - 1);

	return hit;
}

/* Returns true when this query names a hidden type or rule.  With poison set
 * the matching token is rewritten in place.
 *
 * Label writes are special: stock security_context_to_sid() consumes the
 * whole string up to the first NUL, not just the first whitespace token.
 * Scan the same span for every label write so a context that carries a
 * hidden type after a space is still hidden, and so the A/B timing probes
 * execute exactly the same byte count for payloads that differ only in
 * their leading newline.
 */
static __always_inline bool ksu_hide_filter(const char *str, size_t limit,
					    enum ksu_hide_query_mode mode,
					    bool poison)
{
	struct ksu_hide_token src, tgt, cls, task;
	size_t cursor = 0;
	size_t index = 0;
	bool hit;

	if (!str || !limit)
		return false;

	if (mode == KSU_HIDE_QUERY_LABEL_STRICT) {
		struct ksu_hide_token whole = {
			.start = str,
			.len = strnlen(str, limit),
		};

		if (!whole.len)
			return false;
		return ksu_hide_type_filter(&whole, poison);
	}

#ifdef CONFIG_KSU_SUSFS
	/*
	 * The SUSFS inline path never reaches the KSU context parser hook,
	 * so keep the stock-token behavior there and avoid changing the
	 * setprocattr/setxattr filter semantics of that backend.
	 */
	if (mode == KSU_HIDE_QUERY_LABEL) {
		struct ksu_hide_token label;
		if (!ksu_hide_next_token(str, limit, &cursor, &label))
			return false;
		return ksu_hide_type_filter(&label, poison);
	}
#else
	if (mode == KSU_HIDE_QUERY_LABEL) {
		struct ksu_hide_token whole = {
			.start = str,
			.len = strnlen(str, limit),
		};

		if (!whole.len)
			return false;
		return ksu_hide_type_filter(&whole, poison);
	}
#endif

	if (!ksu_hide_next_token(str, limit, &cursor, &src))
		return false;

	if (!ksu_hide_next_token(str, limit, &cursor, &tgt))
		return false;

	if (mode == KSU_HIDE_QUERY_ACCESS || mode == KSU_HIDE_QUERY_TRANS) {
		if (!ksu_hide_next_token(str, limit, &cursor, &cls))
			return false;

		/* sscanf("%hu") needs a sign-optional decimal class.  Without
		 * one the stock handler fails before resolving a context, so
		 * there is nothing to hide in this write.
		 */
		if (cls.start[0] == '+' || cls.start[0] == '-')
			index++;
		if (index >= cls.len || cls.start[index] < '0' ||
		    cls.start[index] > '9')
			return false;
	}

	/* /validatetrans parses old, new, class, task in that order.  The
	 * fourth token is the task context and stock resolves it too.
	 */
	if (mode == KSU_HIDE_QUERY_TRANS &&
	    !ksu_hide_next_token(str, limit, &cursor, &task))
		return false;

	/*
	 * Resolve every token the stock handler would consume before acting on
	 * the verdict.  Short-circuiting on the first hidden token used to let a
	 * candidate skip the remaining filters while its control ran them, which
	 * is one more directional timing signal for the same probe.
	 */
	hit = ksu_hide_type_filter(&src, poison);
	hit |= ksu_hide_type_filter(&tgt, poison);

	if (mode == KSU_HIDE_QUERY_TRANS) {
		hit |= ksu_hide_type_filter(&task, poison);
	} else if (mode == KSU_HIDE_QUERY_ACCESS) {
		hit |= ksu_hide_rule_filter(&src, &tgt, poison);
	}

	return hit;
}

#endif

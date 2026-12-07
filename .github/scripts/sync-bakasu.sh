#!/usr/bin/env bash
# Track BakaSU upstream and move the submodule pin.
#
#   MODE=check  report new upstream commits (create/update the tracking issue)
#   MODE=apply  move the BakaSU submodule to the new upstream commit, verify it
#               still builds, then commit to DEFAULT_BRANCH
#
# Unlike the SUSFS sync this one does not patch files: BakaSU is a submodule, so
# "syncing" means moving the gitlink. The version code (30000 + commit count +
# 700) follows automatically, but only because the submodule history is
# deepened here first - a shallow submodule reports count=1.
#
# Environment:
#   MODE             check | apply            (default: check)
#   SUBMODULE        submodule path           (default: BakaSU)
#   UP_BRANCH        upstream branch          (default: main)
#   DEFAULT_BRANCH   branch to commit to      (default: los24.0-baka-test)
#   SKIP_BUILD_CHECK 1 to skip the compile check in apply mode
#   CHECK_DEVICE     device codename for the compile check (default: alioth)
#   GH_TOKEN         token used by gh (issues only)
set -euo pipefail

MODE="${MODE:-check}"
SUB="${SUBMODULE:-BakaSU}"
UP_BRANCH="${UP_BRANCH:-main}"
DEFAULT_BRANCH="${DEFAULT_BRANCH:-los24.0-baka-test}"
CHECK_DEVICE="${CHECK_DEVICE:-alioth}"

# Files whose signature changes silently break our hand-written extern
# declarations in fs/*.c: the call site still compiles, the kernel links, and
# the mismatch only shows up as memory corruption at runtime. Flag them.
HOOK_FILES="kernel/feature/sucompat.c kernel/feature/sucompat.h \
kernel/runtime/ksud_integration.c kernel/runtime/ksud.h kernel/hook \
kernel/supercall kernel/core/init.c kernel/preinit"

log() { printf '\033[1;34m[*]\033[0m %s\n' "$*"; }
warn() { printf '\033[1;33m[!]\033[0m %s\n' "$*"; }
die() { printf '\033[1;31m[!]\033[0m %s\n' "$*" >&2; exit 1; }

[ -d "$SUB/kernel" ] || die "sync: $SUB submodule not checked out"

PIN="$(git rev-parse "HEAD:$SUB")"

# The version code comes from the commit count, so the shallow submodule that
# actions/checkout produces (depth=1) has to be deepened before anything else.
git -C "$SUB" fetch --unshallow --tags origin 2>/dev/null \
	|| git -C "$SUB" fetch --tags origin
git -C "$SUB" fetch --quiet origin "$UP_BRANCH"
NEW="$(git -C "$SUB" rev-parse FETCH_HEAD)"

ver_of() {
	local count
	count="$(git -C "$SUB" rev-list --count "$1")"
	echo $((30000 + count + 700))
}
tag_of() {
	git -C "$SUB" describe --abbrev=0 --tags "$1" 2>/dev/null || echo unknown
}

PIN_VER="$(ver_of "$PIN")"
NEW_VER="$(ver_of "$NEW")"
NEW_TAG="$(tag_of "$NEW")"

if [ "$NEW" = "$PIN" ]; then
	log "sync: upstream unchanged ($PIN, $NEW_TAG, version $NEW_VER)"
	if [ -n "${GITHUB_STEP_SUMMARY:-}" ]; then
		{
			echo "## BakaSU upstream"
			echo ""
			echo "已是最新：\`$PIN\`（$NEW_TAG，version \`$NEW_VER\`）"
		} >> "$GITHUB_STEP_SUMMARY"
	fi
	exit 0
fi

COMMITS="$(git -C "$SUB" log --oneline "$PIN..$NEW")"
CHANGED="$(git -C "$SUB" diff --name-only "$PIN..$NEW")"
HOOK_CHANGED="$(git -C "$SUB" diff --name-only "$PIN..$NEW" -- $HOOK_FILES || true)"

log "sync: upstream $PIN ($PIN_VER) -> $NEW ($NEW_TAG, version $NEW_VER)"
[ -n "$HOOK_CHANGED" ] && warn "sync: hook-related files changed upstream, review signatures"
if [ "$NEW_VER" -lt "$PIN_VER" ]; then
	warn "sync: version went backwards ($PIN_VER -> $NEW_VER), upstream may have rewritten history"
fi

if [ -n "${GITHUB_STEP_SUMMARY:-}" ]; then
	{
		echo "## BakaSU upstream"
		echo ""
		echo "- pinned: \`$PIN\` (version \`$PIN_VER\`)"
		echo "- upstream: \`$NEW\` ($NEW_TAG, version \`$NEW_VER\`)"
		echo ""
		echo '```'
		echo "$COMMITS"
		echo '```'
		if [ -n "$HOOK_CHANGED" ]; then
			echo ""
			echo "### 钩子相关文件有改动，需人工核对签名"
			echo '```'
			echo "$HOOK_CHANGED"
			echo '```'
		fi
	} >> "$GITHUB_STEP_SUMMARY"
fi

report_issue() { # $1 = title suffix, $2 = body file
	gh label create bakasu-sync --color 1d76db \
		--description "upstream BakaSU sync" --force >/dev/null 2>&1 || true
	local issue
	issue="$(gh issue list --label bakasu-sync --state open --limit 1 \
		--json number --jq '.[0].number' 2>/dev/null || true)"
	if [ -n "${issue:-}" ] && [ "$issue" != "null" ]; then
		gh issue comment "$issue" --body-file "$2" >/dev/null
	else
		gh issue create --title "BakaSU 上游有更新（$1）" \
			--label bakasu-sync --body-file "$2" >/dev/null
	fi
}

make_body() { # $1 = extra note
	local body
	body="$(mktemp)"
	{
		echo "上游 BakaSU 有新提交：\`$PIN\` → \`$NEW\`"
		echo ""
		echo "- 版本号：\`$PIN_VER\` → \`$NEW_VER\`"
		echo "- 最近 tag：\`$NEW_TAG\`"
		echo ""
		if [ -n "$HOOK_CHANGED" ]; then
			echo "> **注意**：以下钩子相关文件有改动，内核侧 \`fs/*.c\` 里手写的 extern 声明可能需要跟着改。编译检查抓不到签名漂移，请人工核对。"
			echo ""
			echo '```'
			echo "$HOOK_CHANGED"
			echo '```'
			echo ""
		fi
		echo "### 提交"
		echo '```'
		echo "$COMMITS"
		echo '```'
		echo ""
		echo "### 变更文件"
		echo '```'
		echo "$CHANGED"
		echo '```'
		echo ""
		echo "$1"
	} > "$body"
	echo "$body"
}

if [ "$MODE" != "apply" ]; then
	BODY="$(make_body "在 Actions 中运行 **Sync BakaSU upstream**（mode=apply）会自动移动 submodule 指针、跑一遍编译检查，然后提交到 \`$DEFAULT_BRANCH\`。")"
	report_issue "$NEW_TAG" "$BODY"
	log "sync: reported upstream $NEW ($NEW_TAG, version $NEW_VER)"
	exit 0
fi

# ---------------------------------------------------------------- apply
git -C "$SUB" checkout -q --detach "$NEW"
log "sync: $SUB now at $NEW ($(git -C "$SUB" rev-parse --short=8 HEAD))"

if [ "${SKIP_BUILD_CHECK:-0}" != "1" ]; then
	log "sync: compile check ($CHECK_DEVICE) with the new pin"
	if ! KSU_CHECK_ONLY=1 bash ./build_kernel.sh "$CHECK_DEVICE" ksu >"${RUNNER_TEMP:-/tmp}/bakasu-check.log" 2>&1; then
		warn "sync: compile check failed, pin rolled back"
		tail -n 60 "${RUNNER_TEMP:-/tmp}/bakasu-check.log" >&2 || true
		git -C "$SUB" checkout -q --detach "$PIN"
		git reset -q -- "$SUB"

		BODY="$(make_body "自动 apply 已中止：新版 BakaSU 在本内核上编译失败，submodule 指针已回滚到 \`$PIN\`。日志末尾：

\`\`\`
$(tail -n 30 "${RUNNER_TEMP:-/tmp}/bakasu-check.log" 2>/dev/null || echo "(日志不可用)")
\`\`\`")"
		report_issue "$NEW_TAG (编译失败)" "$BODY"
		exit 1
	fi
	log "sync: compile check passed"
fi

git add "$SUB"
if git diff --cached --quiet; then
	log "sync: nothing to commit"
	exit 0
fi

{
	echo "BakaSU: bump to $NEW_TAG ($NEW)"
	echo ""
	echo "Upstream commits:"
	echo "$COMMITS"
	if [ -n "$HOOK_CHANGED" ]; then
		echo ""
		echo "WARNING: hook-related files changed upstream. The extern declarations in"
		echo "fs/stat.c, fs/exec.c, fs/open.c and kernel/reboot.c were not re-checked by"
		echo "the compile test; a signature drift still links and fails at runtime."
		echo ""
		echo "$HOOK_CHANGED"
	fi
} > "${RUNNER_TEMP:-/tmp}/bakasu-msg"

git -c user.name="github-actions[bot]" \
	-c user.email="41898282+github-actions[bot]@users.noreply.github.com" \
	commit -q -F "${RUNNER_TEMP:-/tmp}/bakasu-msg"

# The checkout is a few seconds old; if another commit landed meanwhile, rebase
# on top and retry once instead of force-pushing over it.
if ! git push origin "HEAD:${DEFAULT_BRANCH}"; then
	warn "sync: push rejected, rebasing on ${DEFAULT_BRANCH} and retrying"
	git pull --rebase origin "$DEFAULT_BRANCH"
	git push origin "HEAD:${DEFAULT_BRANCH}"
fi

log "sync: committed $NEW ($NEW_TAG, version $NEW_VER) to $DEFAULT_BRANCH"

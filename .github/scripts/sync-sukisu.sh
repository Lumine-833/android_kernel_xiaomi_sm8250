#!/usr/bin/env bash
# Sync the SukiSU kernel tree from the self-hosted upstream into drivers/kernelsu.
#
#   MODE=check  report new upstream commits (create/update the tracking issue)
#   MODE=apply  import kernel/ + uapi/ into drivers/kernelsu, optionally run a
#               KSU_CHECK_ONLY compile, then commit to the SUSFS branch
#
# Only los24.0-suki-susfs may receive sync commits; any other branch is refused.
# There is no scheduled trigger: this script only runs when the workflow is
# dispatched by hand.
#
# Environment:
#   GH_TOKEN         token used by gh (issues only)
#   DEFAULT_BRANCH   branch to commit to (default: los24.0-suki-susfs)
#   PIN_FILE         upstream pin file (default: .github/sukisu-upstream)
#   COMPILE_CHECK    1 = run KSU_CHECK_ONLY before committing (default: 0)
#   CHECK_DEVICE     device codename for the compile check (default: alioth)
set -euo pipefail

MODE="${MODE:-check}"
PIN_FILE="${PIN_FILE:-.github/sukisu-upstream}"
DEFAULT_BRANCH="${DEFAULT_BRANCH:-los24.0-suki-susfs}"
COMPILE_CHECK="${COMPILE_CHECK:-0}"
CHECK_DEVICE="${CHECK_DEVICE:-alioth}"

# Sync targets are whitelisted: the SukiSU tree is only imported into the SUSFS
# branch. los24.0-suki-nova and friends are not sync targets.
SYNC_BRANCH="los24.0-suki-susfs"
KSU_DIR="drivers/kernelsu"
LABEL="sukisu-sync"

die() { echo "sync: $*" >&2; exit 1; }
log() { echo "sync: $*"; }

# Close the open tracking issue(s) once a sync has landed (or has been proven
# unnecessary). Only apply mode calls this: check mode is read-only reporting and
# never closes anything. A missing label matches nothing, so this is a no-op when
# apply runs without a prior check.
close_tracking_issues() {
	local reason="$1" numbers issue
	numbers="$(gh issue list --label "$LABEL" --state open --limit 20 \
		--json number --jq '.[].number' 2>/dev/null || true)"
	if [ -z "$numbers" ]; then
		log "no open '$LABEL' issue to close"
		return 0
	fi
	for issue in $numbers; do
		gh issue comment "$issue" --body "$reason" >/dev/null 2>&1 || true
		if gh issue close "$issue" --reason completed >/dev/null 2>&1; then
			log "closed issue #$issue"
		else
			log "could not close issue #$issue"
		fi
	done
}

case "$MODE" in
	check|apply) ;;
	*) die "unknown mode '$MODE' (expected check or apply)" ;;
esac

[ -f "$PIN_FILE" ] || die "missing pin file $PIN_FILE"

read_pin() { sed -n "s/^$1=//p" "$PIN_FILE" | tail -n1; }
URL="$(read_pin url)"
BRANCH="$(read_pin branch)"
PIN="$(read_pin commit)"
OLD_VER="$(read_pin version)"
API="$(read_pin api)"

[ -n "$URL" ] && [ -n "$BRANCH" ] && [ -n "$PIN" ] \
	|| die "malformed pin file $PIN_FILE (need url/branch/commit)"

if [ "$MODE" = "apply" ] && [ "$DEFAULT_BRANCH" != "$SYNC_BRANCH" ]; then
	die "refusing to commit to '$DEFAULT_BRANCH': only '$SYNC_BRANCH' is a sync target"
fi

# The Forgejo archive endpoint (.../archive/<ref>.tar.gz) does not answer, so the
# upstream is fetched over git. One shallow branch is enough and stays small.
UP_DIR="${RUNNER_TEMP:-/tmp}/sukisu-upstream"
rm -rf "$UP_DIR"
git clone --quiet --depth=200 --branch "$BRANCH" "$URL" "$UP_DIR" \
	|| die "clone failed: $URL ($BRANCH)"

NEW="$(git -C "$UP_DIR" rev-parse HEAD)"
NEW_SHORT="${NEW:0:8}"

# Human readable label for the summary/commit message. The self-hosted API is
# the same one kernel/kbuild-config/version.mk stamps builds from.
NEW_VER=""
if [ -n "$API" ]; then
	NEW_VER="$(curl -sS --max-time 20 "$API/releases/latest" 2>/dev/null \
		| grep -o '"tag_name":"[^"]*"' | head -n1 | cut -d'"' -f4 || true)"
fi
NEW_VER="${NEW_VER:-unknown}"

if [ "$NEW" = "$PIN" ]; then
	log "upstream unchanged ($NEW_SHORT, $NEW_VER)"
	if [ "$MODE" = "apply" ]; then
		close_tracking_issues "上游无变化：pin 已等于 \`$NEW_SHORT\`（$NEW_VER），确认没有待同步内容，关闭。"
	fi
	if [ -n "${GITHUB_STEP_SUMMARY:-}" ]; then
		{
			echo "## SukiSU upstream"
			echo
			echo "无变化：pin 与上游 HEAD 一致（\`$NEW_SHORT\`，$NEW_VER）。"
		} >> "$GITHUB_STEP_SUMMARY"
	fi
	exit 0
fi

# The pin may predate the shallow window (the tree is fetched with --depth=200),
# deepen until the range is walkable so the report can list real commits.
if ! git -C "$UP_DIR" cat-file -e "${PIN}^{commit}" 2>/dev/null; then
	for depth in 500 1500 4000; do
		git -C "$UP_DIR" fetch --quiet --deepen="$depth" origin "$BRANCH" 2>/dev/null || true
		git -C "$UP_DIR" cat-file -e "${PIN}^{commit}" 2>/dev/null && break
	done
fi

if git -C "$UP_DIR" cat-file -e "${PIN}^{commit}" 2>/dev/null; then
	COMMITS="$(git -C "$UP_DIR" log --oneline "$PIN..$NEW")"
	CHANGED="$(git -C "$UP_DIR" diff --name-only "$PIN..$NEW" -- kernel uapi | head -n 300)"
	COUNT="$(git -C "$UP_DIR" rev-list --count "$PIN..$NEW")"
else
	COMMITS="(pin ${PIN:0:8} 不在浅克隆历史内，无法列出提交范围)"
	CHANGED="(不可用)"
	COUNT="unknown"
fi

if [ -n "${GITHUB_STEP_SUMMARY:-}" ]; then
	{
		echo "## SukiSU upstream"
		echo
		echo "- pinned: \`$PIN\` ($OLD_VER)"
		echo "- upstream: \`$NEW\` ($NEW_VER)"
		echo "- commits: $COUNT"
		echo
		echo '```'
		echo "$COMMITS"
		echo '```'
	} >> "$GITHUB_STEP_SUMMARY"
fi

if [ "$MODE" != "apply" ]; then
	BODY="$(mktemp)"
	{
		echo "上游 SukiSU 有新提交：\`$PIN\` → \`$NEW\` ($NEW_VER)"
		echo
		echo "### 提交"
		echo '```'
		echo "$COMMITS"
		echo '```'
		echo
		echo "### 变更文件（kernel/ + uapi/）"
		echo '```'
		echo "$CHANGED"
		echo '```'
		echo
		echo "在 Actions 中运行 **Sync SukiSU upstream**（mode=apply）即可导入 \`kernel/\` 与 \`uapi/\` 并提交到 \`$SYNC_BRANCH\`。"
	} > "$BODY"

	gh label create "$LABEL" --color 1d76db \
		--description "upstream SukiSU sync" --force >/dev/null 2>&1 || true
	ISSUE="$(gh issue list --label "$LABEL" --state open --limit 1 \
		--json number --jq '.[0].number' 2>/dev/null || true)"
	if [ -n "${ISSUE:-}" ] && [ "$ISSUE" != "null" ]; then
		gh issue comment "$ISSUE" --body-file "$BODY" >/dev/null
	else
		gh issue create --title "SukiSU 上游有更新（$NEW_VER）" \
			--label "$LABEL" --body-file "$BODY" >/dev/null
	fi
	echo "sync: reported upstream $NEW_SHORT ($NEW_VER), $COUNT commit(s)"
	exit 0
fi

# ------------------------------------------------------------------ apply

[ -d "$UP_DIR/kernel" ] || die "upstream has no kernel/ directory"
[ -d "$UP_DIR/uapi" ] || die "upstream has no top-level uapi/ directory"
[ -f "$UP_DIR/kernel/Kbuild" ] || die "unexpected layout: kernel/Kbuild missing"
grep -q 'config KSU' "$UP_DIR/kernel/Kconfig" || die "unexpected layout: CONFIG_KSU missing"

# Import the kernel tree. setup.sh is an out-of-tree helper we never vendor, and
# include/uapi is handled below because upstream ships it as a symlink.
log "importing $UP_DIR/kernel -> $KSU_DIR"
rsync -a --delete \
	--exclude='/setup.sh' \
	--exclude='/include/uapi' \
	"$UP_DIR/kernel/" "$KSU_DIR/"

# Upstream keeps the UAPI headers in <repo>/uapi and links kernel/include/uapi to
# it. A vendored tree cannot follow that link, so materialise the headers in
# place: drivers/kernelsu/include/uapi/*.h, same as the pre-sync layout.
rm -rf "$KSU_DIR/include/uapi"
mkdir -p "$KSU_DIR/include/uapi"
cp -a "$UP_DIR"/uapi/. "$KSU_DIR/include/uapi/"
rm -f "$KSU_DIR/setup.sh"

[ -f "$KSU_DIR/core/init.c" ] || die "sync incomplete: core/init.c missing"
[ -f "$KSU_DIR/include/uapi/supercall.h" ] || die "sync incomplete: uapi headers missing"
[ -f "$KSU_DIR/preinit/runner/runner_xxd.h" ] || die "sync incomplete: preinit runner blob missing"

# Local adaptations kept outside upstream, re-applied after every import so a
# future sync cannot silently drop them. Must run at the checkout root because
# the hunks carry a/drivers/... paths; a stale patch aborts the sync instead of
# being skipped, and git's own diagnostics are printed so the failing hunk is
# visible in the job log.
for patch in .github/patches/kernelsu-*.patch; do
	[ -f "$patch" ] || continue
	if git apply --reverse --check "$patch" >/dev/null 2>&1; then
		log "local patch already applied: $patch"
	elif apply_err="$(git apply --check "$patch" 2>&1)"; then
		git apply "$patch"
		log "applied local patch: $patch"
	else
		if [ -n "$apply_err" ]; then
			printf '%s\n' "$apply_err" >&2
		fi
		die "local patch $patch no longer applies to the imported tree; rebase it before syncing"
	fi
done

SYNCED="$(git status --porcelain -- "$KSU_DIR" | wc -l | tr -d ' ')"
log "working tree changes under $KSU_DIR: $SYNCED"

if [ "$COMPILE_CHECK" = "1" ]; then
	log "compile check: KSU_CHECK_ONLY=1 build_kernel.sh $CHECK_DEVICE ksu"
	if ! KSU_CHECK_ONLY=1 bash ./build_kernel.sh "$CHECK_DEVICE" ksu; then
		if [ -n "${GITHUB_STEP_SUMMARY:-}" ]; then
			{
				echo "## 同步中止"
				echo
				echo "编译检查失败，**未提交**，tracking issue 保持打开。工作区保留修改供排查。"
			} >> "$GITHUB_STEP_SUMMARY"
		fi
		die "compile check failed; nothing committed"
	fi
	log "compile check passed"
fi

cat > "$PIN_FILE" <<EOF
url=$URL
branch=$BRANCH
commit=$NEW
version=$NEW_VER
api=$API
EOF

git add -A -- "$KSU_DIR"
git add -f -- "$PIN_FILE"

if git diff --cached --quiet; then
	log "nothing to commit"
	close_tracking_issues \
		"导入后无差异：\`$KSU_DIR\` 已与 \`$NEW_SHORT\`（$NEW_VER）一致，关闭。"
	exit 0
fi

git -c user.name="github-actions[bot]" \
   -c user.email="41898282+github-actions[bot]@users.noreply.github.com" \
   commit -m "SukiSU: sync upstream $BRANCH $NEW_VER ($NEW_SHORT)" \
   -m "Imported kernel/ and uapi/ from $URL ($BRANCH)." \
   -m "Upstream commits:" -m "$COMMITS"

# The checkout is a few seconds old; if another commit landed meanwhile, rebase
# on top and retry once instead of force-pushing over it.
if ! git push origin "HEAD:${DEFAULT_BRANCH}"; then
	echo "sync: push rejected, rebasing on ${DEFAULT_BRANCH} and retrying"
	git pull --rebase origin "$DEFAULT_BRANCH"
	git push origin "HEAD:${DEFAULT_BRANCH}"
fi

SYNCED_SHA="$(git rev-parse HEAD)"

if [ -n "${GITHUB_STEP_SUMMARY:-}" ]; then
	{
		echo "## 同步完成"
		echo
		echo "已提交到 \`$DEFAULT_BRANCH\`：\`$PIN\` → \`$NEW\` ($NEW_VER)，提交 \`${SYNCED_SHA:0:8}\`。"
	} >> "$GITHUB_STEP_SUMMARY"
fi

close_tracking_issues "已同步：\`$PIN\` → \`$NEW\`（$NEW_VER），提交 \`${SYNCED_SHA:0:8}\` 到 \`$DEFAULT_BRANCH\`。关闭。"

echo "sync: committed $NEW_SHORT ($NEW_VER) to $DEFAULT_BRANCH"

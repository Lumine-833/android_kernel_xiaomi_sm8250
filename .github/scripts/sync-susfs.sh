#!/usr/bin/env bash
# Sync the SUSFS core files from upstream simonpunk/susfs4ksu.
#
#   MODE=check  report new upstream commits (create/update the tracking issue)
#   MODE=apply  import the three core files, re-apply the 4.19 adaptations and
#               open (or update) a draft pull request
#
# Environment:
#   GH_TOKEN        token used by gh (issues / pull requests)
#   DEFAULT_BRANCH  branch the PR targets (default: los24.0-suki-susfs)
#   PIN_FILE        upstream pin file (default: .github/susfs-upstream)
set -euo pipefail

MODE="${MODE:-check}"
PIN_FILE="${PIN_FILE:-.github/susfs-upstream}"
DEFAULT_BRANCH="${DEFAULT_BRANCH:-los24.0-suki-susfs}"

URL="$(sed -n 's/^url=//p' "$PIN_FILE")"
BRANCH="$(sed -n 's/^branch=//p' "$PIN_FILE")"
PIN="$(sed -n 's/^commit=//p' "$PIN_FILE")"
OLD_VER="$(sed -n 's/^version=//p' "$PIN_FILE")"

if [ -z "$URL" ] || [ -z "$BRANCH" ] || [ -z "$PIN" ]; then
	echo "sync: malformed pin file $PIN_FILE" >&2
	exit 1
fi

UP_DIR="${RUNNER_TEMP:-/tmp}/susfs-upstream"
rm -rf "$UP_DIR"
git clone --quiet --depth=100 --branch "$BRANCH" "$URL" "$UP_DIR"

NEW="$(git -C "$UP_DIR" rev-parse HEAD)"
NEW_VER="$(sed -n 's/.*#define SUSFS_VERSION "\(.*\)"/\1/p' \
	"$UP_DIR/kernel_patches/include/linux/susfs.h" | head -n1)"
NEW_VER="${NEW_VER:-unknown}"

write_summary() {
	if [ -n "${GITHUB_STEP_SUMMARY:-}" ]; then
		{
			echo "## SUSFS upstream"
			echo ""
			echo "- pinned: \`$PIN\` ($OLD_VER)"
			echo "- upstream: \`$NEW\` ($NEW_VER)"
			echo ""
			echo '```'
			git -C "$UP_DIR" log --oneline "$PIN..$NEW" || true
			echo '```'
		} >> "$GITHUB_STEP_SUMMARY"
	fi
}

if [ "$NEW" = "$PIN" ]; then
	echo "sync: upstream unchanged ($NEW, $NEW_VER)"
	write_summary
	exit 0
fi

write_summary

COMMITS="$(git -C "$UP_DIR" log --oneline "$PIN..$NEW")"
CHANGED="$(git -C "$UP_DIR" diff --name-only "$PIN..$NEW")"

if [ "$MODE" != "apply" ]; then
	BODY="$(mktemp)"
	{
		echo "上游 SUSFS 有新提交：\`$PIN\` → \`$NEW\` ($NEW_VER)"
		echo ""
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
		echo "在 Actions 中手动运行 **Sync SUSFS upstream**（mode=apply）可生成同步 PR。"
	} > "$BODY"

	gh label create susfs-sync --color 0e8a16 \
		--description "upstream SUSFS sync" --force >/dev/null 2>&1 || true
	ISSUE="$(gh issue list --label susfs-sync --state open --limit 1 \
		--json number --jq '.[0].number' 2>/dev/null || true)"
	if [ -n "${ISSUE:-}" ] && [ "$ISSUE" != "null" ]; then
		gh issue comment "$ISSUE" --body-file "$BODY" >/dev/null
	else
		gh issue create --title "SUSFS 上游有更新（$NEW_VER）" \
			--label susfs-sync --body-file "$BODY" >/dev/null
	fi
	echo "sync: reported upstream $NEW ($NEW_VER)"
	exit 0
fi

python3 .github/scripts/port-susfs-419.py "$UP_DIR" .

python3 - <<'PY'
import pathlib
import sys

src = pathlib.Path("fs/susfs.c").read_text()
if "susfs_handle_sdcard_inode_event" not in src:
    sys.exit("sanity: sdcard handler missing")
if "handle_inode_event" in src:
    sys.exit("sanity: fsnotify ops still use handle_inode_event")
if "kfree_rcu(old_bitmap, rcu);" in src and "if (old_bitmap)" not in src:
    sys.exit("sanity: unguarded kfree_rcu(old_bitmap)")
PY

cat > "$PIN_FILE" <<EOF
url=$URL
branch=$BRANCH
commit=$NEW
version=$NEW_VER
EOF

if git diff --quiet -- fs/susfs.c include/linux/susfs.h include/linux/susfs_def.h; then
	# Only the pin moved (upstream touched other files); record it directly.
	git add -f "$PIN_FILE"
	git -c user.name="github-actions[bot]" \
		-c user.email="41898282+github-actions[bot]@users.noreply.github.com" \
		commit -m "SUSFS: record upstream pin $NEW_VER ($NEW)"
	git push origin "HEAD:${DEFAULT_BRANCH}"
	echo "sync: pin updated, no core changes"
	exit 0
fi

BRANCH_NAME="susfs-sync/${NEW:0:8}"
git checkout -B "$BRANCH_NAME"
git add fs/susfs.c include/linux/susfs.h include/linux/susfs_def.h
git add -f "$PIN_FILE"
git -c user.name="github-actions[bot]" \
	-c user.email="41898282+github-actions[bot]@users.noreply.github.com" \
	commit -m "SUSFS: sync upstream $NEW_VER ($NEW)"
git push --force -u origin "$BRANCH_NAME"

PR_BODY="$(mktemp)"
{
	echo "自动同步上游 \`simonpunk/susfs4ksu\`：\`$PIN\` → \`$NEW\` ($NEW_VER)"
	echo ""
	echo "### 上游提交"
	echo '```'
	echo "$COMMITS"
	echo '```'
	echo ""
	echo "### 上游变更文件"
	echo '```'
	echo "$CHANGED"
	echo '```'
	echo ""
	echo "### 已自动处理"
	echo "- 复制 \`fs/susfs.c\`、\`include/linux/susfs.h\`、\`include/linux/susfs_def.h\`"
	echo "- 重新应用 4.19 适配：fsnotify \`handle_event\`、\`kfree_rcu\` 空指针保护、\`susfs_def.h\` 头文件"
	echo ""
	echo "### 需要人工确认"
	echo "- 上游若还改了其他内核文件（callsite），需要手动移植到本树"
	echo "- 合入前请手动触发一次 **Build Kernel** 验证编译"
} > "$PR_BODY"

gh label create susfs-sync --color 0e8a16 \
	--description "upstream SUSFS sync" --force >/dev/null 2>&1 || true

PR_OK=0
if gh pr view "$BRANCH_NAME" --json number >/dev/null 2>&1; then
	gh pr comment "$BRANCH_NAME" --body "已更新到 \`$NEW\` ($NEW_VER)" >/dev/null || true
	PR_OK=1
elif gh pr create --draft --base "$DEFAULT_BRANCH" --head "$BRANCH_NAME" \
	--title "SUSFS: sync upstream $NEW_VER" --label susfs-sync --body-file "$PR_BODY"; then
	PR_OK=1
fi

if [ "$PR_OK" != "1" ]; then
	# Repos created before 2023 need Settings -> Actions -> General ->
	# "Allow GitHub Actions to create and approve pull requests". Until that
	# is enabled, report the ready-made branch instead of failing the run.
	echo "::warning::cannot create a pull request; reporting the branch in an issue"
	REPO="${GITHUB_REPOSITORY:-$(gh repo view --json nameWithOwner -q .nameWithOwner)}"
	FALLBACK="$(mktemp)"
	{
		echo "上游 SUSFS 已同步到分支 \`$BRANCH_NAME\`，但 GitHub Actions 无权创建 PR。"
		echo ""
		echo "手动建 PR：https://github.com/${REPO}/compare/${DEFAULT_BRANCH}...${BRANCH_NAME}?expand=1"
		echo ""
		echo "或启用仓库 Settings → Actions → General → “Allow GitHub Actions to create and approve pull requests”。"
		echo ""
		echo "### 上游提交"
		echo '```'
		echo "$COMMITS"
		echo '```'
		echo ""
		echo "### 上游变更文件"
		echo '```'
		echo "$CHANGED"
		echo '```'
	} > "$FALLBACK"
	ISSUE="$(gh issue list --label susfs-sync --state open --limit 1 \
		--json number --jq '.[0].number' 2>/dev/null || true)"
	if [ -n "${ISSUE:-}" ] && [ "$ISSUE" != "null" ]; then
		gh issue comment "$ISSUE" --body-file "$FALLBACK" >/dev/null
	else
		gh issue create --title "SUSFS 同步待建 PR（$NEW_VER）" \
			--label susfs-sync --body-file "$FALLBACK" >/dev/null
	fi
	exit 0
fi

echo "sync: PR updated for $NEW ($NEW_VER)"

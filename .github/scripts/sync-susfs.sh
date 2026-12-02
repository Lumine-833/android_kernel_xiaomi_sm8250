#!/usr/bin/env bash
# Sync the SUSFS core files from upstream simonpunk/susfs4ksu.
#
#   MODE=check  report new upstream commits (create/update the tracking issue)
#   MODE=apply  import the three core files, re-apply the 4.19 adaptations and
#               commit directly to the default branch
#
# Environment:
#   GH_TOKEN        token used by gh (issues only)
#   DEFAULT_BRANCH  branch to commit to (default: los24.0-suki-susfs)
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
		echo "在 Actions 中手动运行 **Sync SUSFS upstream**（mode=apply）可直接提交到 \`$DEFAULT_BRANCH\`。"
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

git add fs/susfs.c include/linux/susfs.h include/linux/susfs_def.h
git add -f "$PIN_FILE"

if git diff --cached --quiet; then
	echo "sync: nothing to commit"
	exit 0
fi

git -c user.name="github-actions[bot]" \
	-c user.email="41898282+github-actions[bot]@users.noreply.github.com" \
	commit -m "SUSFS: sync upstream $NEW_VER ($NEW)" \
	-m "Upstream commits:" -m "$COMMITS"

# The checkout is a few seconds old; if another commit landed meanwhile,
# rebase on top and retry once instead of force-pushing over it.
if ! git push origin "HEAD:${DEFAULT_BRANCH}"; then
	echo "sync: push rejected, rebasing on ${DEFAULT_BRANCH} and retrying"
	git pull --rebase origin "$DEFAULT_BRANCH"
	git push origin "HEAD:${DEFAULT_BRANCH}"
fi

echo "sync: committed $NEW ($NEW_VER) to $DEFAULT_BRANCH"

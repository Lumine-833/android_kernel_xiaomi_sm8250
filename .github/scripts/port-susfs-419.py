#!/usr/bin/env python3
"""Import the SUSFS core files from an upstream checkout and re-apply the
adaptations this kernel tree needs for Linux 4.19.

Usage: port-susfs-419.py <upstream-repo-dir> <kernel-tree-dir>

The script is intentionally strict: if upstream changed the areas we adapt
(fsnotify handler, kfree_rcu guards) in a way the rewrite cannot recognise,
it fails instead of producing a half-ported tree.
"""
from __future__ import annotations

import re
import sys
from pathlib import Path

FILES = (
    "fs/susfs.c",
    "include/linux/susfs.h",
    "include/linux/susfs_def.h",
)


def read_text(path: Path) -> str:
    return path.read_text(encoding="utf-8", errors="surrogateescape").replace("\r\n", "\n")


def guard_kfree_rcu(text: str) -> str:
    """On 4.19 the bitmap is NULL on the first set; __call_rcu(NULL) panics."""
    lines = text.split("\n")
    out: list[str] = []
    for line in lines:
        match = re.match(r"^(\t*)kfree_rcu\(old_bitmap, rcu\);$", line)
        if match and not (out and re.match(r"^\t*if \(old_bitmap\)$", out[-1])):
            indent = match.group(1)
            out.append(f"{indent}if (old_bitmap)")
            out.append(f"{indent}\tkfree_rcu(old_bitmap, rcu);")
        else:
            out.append(line)
    return "\n".join(out)


def adapt_fsnotify(text: str) -> str:
    """4.19 only has fsnotify_ops.handle_event(group, inode, mask, data,
    data_type, file_name, cookie, iter_info)."""
    if "handle_inode_event" not in text and "const struct qstr *file_name" not in text:
        return text

    new_sig = (
        "static int susfs_handle_sdcard_inode_event(struct fsnotify_group *group,\n"
        "\t\t\t\t\t   struct inode *inode,\n"
        "\t\t\t\t\t   u32 mask, const void *data, int data_type,\n"
        "\t\t\t\t\t   const unsigned char *file_name, u32 cookie,\n"
        "\t\t\t\t\t   struct fsnotify_iter_info *iter_info)\n"
        "{\n"
        "\t(void)group;\n"
        "\t(void)inode;\n"
        "\t(void)data;\n"
        "\t(void)data_type;\n"
        "\t(void)cookie;\n"
        "\t(void)iter_info;\n"
    )
    text, count = re.subn(
        r"static int susfs_handle_sdcard_inode_event\([^)]*\)\s*\n\{",
        new_sig,
        text,
        count=1,
    )
    if count != 1:
        raise SystemExit("port: cannot rewrite the fsnotify handler signature")

    name_check = "if (!file_name || memcmp(file_name, \"Android\", 7) || file_name[7] != '\\0')"
    text, count = re.subn(
        r'if \(!file_name \|\| file_name->len != 7 \|\|\s*\n?\s*memcmp\(file_name->name, "Android", 7\)\)',
        lambda _match: name_check,
        text,
        count=1,
    )
    if count != 1:
        raise SystemExit("port: cannot rewrite the fsnotify name check")

    text, count = re.subn(
        r"\.handle_inode_event(\s*)=(\s*)susfs_handle_sdcard_inode_event",
        ".handle_event\\1=\\2susfs_handle_sdcard_inode_event",
        text,
        count=1,
    )
    if count != 1:
        raise SystemExit("port: cannot rewrite the fsnotify_ops field")
    return text


def adapt_def_h(text: str) -> str:
    needed = ["#include <linux/cred.h>", "#include <linux/thread_info.h>"]
    missing = [inc for inc in needed if inc not in text]
    if not missing:
        return text
    lines = text.split("\n")
    for index, line in enumerate(lines):
        if line.strip() == "#include <linux/string.h>":
            lines[index + 1:index + 1] = missing
            return "\n".join(lines)
    raise SystemExit("port: cannot find the include anchor in susfs_def.h")


def main() -> None:
    if len(sys.argv) != 3:
        raise SystemExit("usage: port-susfs-419.py <upstream-repo> <kernel-tree>")
    upstream = Path(sys.argv[1]) / "kernel_patches"
    tree = Path(sys.argv[2])

    for rel in FILES:
        source = upstream / rel
        if not source.is_file():
            raise SystemExit(f"port: missing upstream file {source}")
        text = read_text(source)
        if rel == "fs/susfs.c":
            text = adapt_fsnotify(guard_kfree_rcu(text))
        elif rel == "include/linux/susfs_def.h":
            text = adapt_def_h(text)
        (tree / rel).write_text(text, encoding="utf-8", newline="\n")

    print("port: imported " + ", ".join(FILES))


if __name__ == "__main__":
    main()

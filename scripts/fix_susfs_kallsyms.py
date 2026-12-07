#!/usr/bin/env python3
"""Fix the missing iterator declaration in the SUSFS kallsyms filter."""
from pathlib import Path

path = Path("kernel_workspace/common/scripts/kallsyms.c")
if not path.is_file():
    raise SystemExit(f"[-] Missing expected source file: {path}")

source = path.read_text()
broken = "for (p = ksu_susfs_prefixes; *p; p++)"
fixed = "for (__typeof__(&ksu_susfs_prefixes[0]) p = ksu_susfs_prefixes; *p; p++)"

count = source.count(broken)
if count == 1:
    source = source.replace(broken, fixed, 1)
    path.write_text(source)
    print("[+] Fixed SUSFS kallsyms iterator: declared p using the array element pointer type.")
elif count == 0 and source.count(fixed) == 1:
    print("[i] SUSFS kallsyms iterator fix is already present.")
else:
    raise SystemExit(
        f"[-] Expected exactly one unpatched SUSFS iterator, found {count}; "
        "refusing to modify an unexpected source layout."
    )

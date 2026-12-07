#!/usr/bin/env python3
"""Fix the SUSFS kallsyms iterator declaration in whichever common-tree file contains it."""
from pathlib import Path

common = Path("kernel_workspace/common")
if not common.is_dir():
    raise SystemExit(f"[-] Missing expected kernel source directory: {common}")

broken = "for (p = ksu_susfs_prefixes; *p; p++)"
fixed = "for (__typeof__(&ksu_susfs_prefixes[0]) p = ksu_susfs_prefixes; *p; p++)"

# SUSFS revisions have placed this filter in different kallsyms.c files.
# Search the actual source tree instead of assuming scripts/kallsyms.c.
matches = []
already_fixed = []
for path in common.rglob("kallsyms.c"):
    try:
        source = path.read_text()
    except (OSError, UnicodeError):
        continue

    if broken in source:
        matches.append((path, source))
    elif fixed in source:
        already_fixed.append(path)

if len(matches) == 1:
    path, source = matches[0]
    source = source.replace(broken, fixed, 1)
    path.write_text(source)
    print(f"[+] Fixed SUSFS kallsyms iterator declaration in {path}.")
elif len(matches) == 0 and len(already_fixed) == 1:
    print(f"[i] SUSFS kallsyms iterator fix is already present in {already_fixed[0]}.")
elif len(matches) == 0 and len(already_fixed) == 0:
    raise SystemExit(
        "[-] Could not find the SUSFS kallsyms iterator in any common/**/kallsyms.c. "
        "No source was modified; inspect the checked-out SUSFS patch and source tree."
    )
else:
    paths = [str(path) for path, _ in matches] + [str(path) for path in already_fixed]
    raise SystemExit(
        "[-] Found multiple SUSFS kallsyms iterator locations; refusing an ambiguous edit: "
        + ", ".join(paths)
    )

#!/usr/bin/env python3
"""Fix the SUSFS kallsyms prefix iterator when the upstream patch needs the type fix."""
from pathlib import Path
import re

common = Path("kernel_workspace/common")
if not common.is_dir():
    raise SystemExit(f"[-] Missing expected kernel source directory: {common}")

# Do not assume the SUSFS code stays in a file named kallsyms.c. Some kernel
# layouts/patch revisions move the helper or change the surrounding file.
loop_re = re.compile(
    r"for\\s*\\(\\s*p\\s*=\\s*ksu_susfs_prefixes\\s*;"
)
fixed_re = re.compile(
    r"for\\s*\\(\\s*__typeof__\\s*\\(\\s*&\\s*ksu_susfs_prefixes\\s*\\[\\s*0\\s*\\]\\s*\\)\\s+p\\s*=\\s*ksu_susfs_prefixes\\s*;"
)

matches = []
already_fixed = []
references = []

for path in common.rglob("*"):
    if not path.is_file() or path.suffix not in {".c", ".h"}:
        continue
    try:
        source = path.read_text()
    except (OSError, UnicodeError):
        continue

    if "ksu_susfs_prefixes" not in source:
        continue
    references.append((path, source))

    if loop_re.search(source):
        matches.append((path, source))
    elif fixed_re.search(source):
        already_fixed.append(path)

if len(matches) == 1:
    path, source = matches[0]
    source, count = loop_re.subn(
        "for (__typeof__(&ksu_susfs_prefixes[0]) p = ksu_susfs_prefixes;",
        source,
        count=1,
    )
    if count != 1:
        raise SystemExit("[-] Iterator match changed during replacement; refusing to continue.")
    path.write_text(source)
    print(f"[+] Fixed SUSFS kallsyms iterator declaration in {path}.")
elif len(matches) == 0 and len(already_fixed) == 1:
    print(f"[i] SUSFS kallsyms iterator fix is already present in {already_fixed[0]}.")
elif len(matches) == 0 and len(references) == 0:
    print("[i] This SUSFS revision does not contain ksu_susfs_prefixes; iterator fix is not applicable.")
elif len(matches) == 0:
    locations = []
    for path, source in references:
        for number, line in enumerate(source.splitlines(), 1):
            if "ksu_susfs_prefixes" in line:
                locations.append(f"{path}:{number}: {line.strip()}")
    raise SystemExit(
        "[-] Found ksu_susfs_prefixes, but its loop does not match the known declaration "
        "and is not already fixed. Inspect these locations:\\n" + "\\n".join(locations[:20])
    )
else:
    paths = [str(path) for path, _ in matches] + [str(path) for path in already_fixed]
    raise SystemExit(
        "[-] Found multiple SUSFS kallsyms iterator locations; refusing an ambiguous edit: "
        + ", ".join(paths)
    )

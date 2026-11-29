#!/usr/bin/env python3
"""Anchor-checked compatibility repair for SUSFS hunks on Android 16 6.12 LTS.

The upstream 6.12 SUSFS patch's clone_mnt(), show_map_vma(), and statx
hunks drifted from Google's current LTS source. Reapply the rejected logic at
semantic anchors; never discard a reject unless the corresponding hook is
present and verified.
"""
from pathlib import Path
import re
import sys

ROOT = Path("common")

def die(msg):
    raise SystemExit("[-] SUSFS compatibility repair: " + msg)

def replace_once(text, old, new, label):
    n = text.count(old)
    if n == 0:
        if new in text:
            return text
        die(f"{label}: anchor not found")
    if n != 1:
        die(f"{label}: anchor occurs {n} times, expected exactly one")
    return text.replace(old, new, 1)

def function_region(src, signature, next_signature):
    start = src.find(signature)
    if start < 0:
        die(f"function not found: {signature}")
    end = src.find(next_signature, start + len(signature))
    if end < 0:
        die(f"end marker not found after {signature}")
    return start, end, src[start:end]

def fix_namespace():
    p = ROOT / "fs/namespace.c"
    s = p.read_text()
    start = s.find("static struct mount *clone_mnt(")
    if start < 0:
        die("namespace: clone_mnt() not found")
    end = s.find("\nstatic ", start + 1)
    if end < 0:
        die("namespace: end of clone_mnt() not found")
    region = s[start:end]

    decl = """#ifdef CONFIG_KSU_SUSFS_SUS_MOUNT
\tbool is_mnt_ksu_unshared = false;

\t// - We will just stop checking for ksu process if /sdcard/Android is accessible,
\t//   for the sake of performance
\tif (static_branch_unlikely(&susfs_is_sdcard_android_data_not_decrypted)) {
\t\t// - If /sdcard/Android is still not accessible, we keep checking for mounts
\t\t//   mounted by ksu process
\t\tif (susfs_is_current_ksu_domain()) {
\t\t\t// - If it is unsharing, re-use the old->mnt_id without ida.
\t\t\tif (flag & CL_COPY_MNT_NS) {
\t\t\t\tmnt = susfs_alloc_unshare_ksu_vfsmnt(old->mnt_devname, old->mnt_id);
\t\t\t\tis_mnt_ksu_unshared = true;
\t\t\t\tgoto bypass_orig_flow;
\t\t\t}
\t\t\tmnt = susfs_alloc_non_unshare_ksu_vfsmnt(old->mnt_devname);
\t\t\tgoto bypass_orig_flow;
\t\t}
\t}
\tif (old->mnt_id >= DEFAULT_KSU_MNT_ID) {
\t\tmnt = susfs_alloc_non_unshare_ksu_vfsmnt(old->mnt_devname);
\t\tgoto bypass_orig_flow;
\t}
#endif // #ifdef CONFIG_KSU_SUSFS_SUS_MOUNT
"""
    alloc = "\tmnt = alloc_vfsmnt(old->mnt_devname);"
    if "is_mnt_ksu_unshared = false;" not in region:
        if region.count(alloc) != 1:
            die("namespace: alloc_vfsmnt() anchor not unique")
        region = region.replace(alloc, decl + "\n" + alloc, 1)
    label = "\tbypass_orig_flow:\n#endif // #ifdef CONFIG_KSU_SUSFS_SUS_MOUNT"
    if "bypass_orig_flow:" not in region:
        region = region.replace(alloc, alloc + "\n#ifdef CONFIG_KSU_SUSFS_SUS_MOUNT\nbypass_orig_flow:\n#endif // #ifdef CONFIG_KSU_SUSFS_SUS_MOUNT", 1)
    flag_anchor = "\tmnt->mnt.mnt_flags &= ~(MNT_WRITE_HOLD|MNT_MARKED|MNT_INTERNAL);"
    flag_code = """#ifdef CONFIG_KSU_SUSFS_SUS_MOUNT
\tif (unlikely(is_mnt_ksu_unshared))
\t\tmnt->mnt.mnt_flags |= VFSMOUNT_MNT_FLAGS_KSU_UNSHARED_MNT;
#endif // #ifdef CONFIG_KSU_SUSFS_SUS_MOUNT"""
    if "VFSMOUNT_MNT_FLAGS_KSU_UNSHARED_MNT" not in region:
        if region.count(flag_anchor) != 1:
            die("namespace: mnt_flags anchor not unique")
        region = region.replace(flag_anchor, flag_anchor + "\n\n" + flag_code, 1)
    s = s[:start] + region + s[end:]
    p.write_text(s)
    check = p.read_text()
    if "susfs_alloc_unshare_ksu_vfsmnt(old->mnt_devname, old->mnt_id)" not in check or "is_mnt_ksu_unshared = false;" not in check or "VFSMOUNT_MNT_FLAGS_KSU_UNSHARED_MNT" not in check:
        die("namespace: SUS_MOUNT clone_mnt verification failed")
    (ROOT / "fs/namespace.c.rej").unlink(missing_ok=True)
    print("[+] namespace.c: clone_mnt SUS_MOUNT logic applied")

def fix_task_mmu():
    p = ROOT / "fs/proc/task_mmu.c"
    s = p.read_text()
    if "#include <linux/susfs_def.h>" not in s:
        anchor = "#include <trace/hooks/mm.h>"
        if anchor not in s:
            die("task_mmu: cannot find include anchor")
        s = s.replace(anchor, anchor + "\n#if defined(CONFIG_KSU_SUSFS_SUS_KSTAT) || defined(CONFIG_KSU_SUSFS_SUS_MAP) || defined(CONFIG_KSU_SUSFS_OPEN_REDIRECT)\n#include <linux/susfs_def.h>\n#endif", 1)

    if "susfs_sus_kstat_spoof_show_map_vma" not in s:
        anchor = "static void\nshow_map_vma("
        decl = """#ifdef CONFIG_KSU_SUSFS_SUS_KSTAT
extern void susfs_sus_kstat_spoof_show_map_vma(struct inode *inode, dev_t *out_dev, unsigned long *out_ino);
#endif // #ifdef CONFIG_KSU_SUSFS_SUS_KSTAT
"""
        if anchor not in s:
            die("task_mmu: show_map_vma declaration anchor not found")
        s = s.replace(anchor, decl + anchor, 1)

    sig = "show_map_vma(struct seq_file *m, struct vm_area_struct *vma)"
    start = s.find(sig)
    if start < 0:
        die("task_mmu: show_map_vma() not found")
    end = s.find("\nstatic ", start + len(sig))
    if end < 0:
        die("task_mmu: show_map_vma end not found")
    region = s[start:end]

    if "char *spoofed_redirected_name = NULL;" not in region:
        anchor = "\tdev_t dev = 0;"
        region = replace_once(region, anchor, anchor + "\n#ifdef CONFIG_KSU_SUSFS_OPEN_REDIRECT\n\tchar *spoofed_redirected_name = NULL;\n#endif // #ifdef CONFIG_KSU_SUSFS_OPEN_REDIRECT", "task_mmu open redirect local")

    inode_anchor = "\t\tconst struct inode *inode = file_user_inode(vma->vm_file);"
    hooks = """#ifdef CONFIG_KSU_SUSFS_OPEN_REDIRECT
\t\tif (SUSFS_IS_INODE_OPEN_REDIRECT(inode)) {
\t\t\tif (!susfs_open_redirect_spoof_show_map_vma_srcu((struct inode *)inode, &ino, &dev, &spoofed_redirected_name)) {
\t\t\t\tpgoff = ((loff_t)vma->vm_pgoff) << PAGE_SHIFT;
\t\t\t\tgoto orig_flow;
\t\t\t}
\t\t}
#endif // #ifdef CONFIG_KSU_SUSFS_OPEN_REDIRECT
#ifdef CONFIG_KSU_SUSFS_SUS_MAP
\t\tif (SUSFS_IS_INODE_SUS_MAP(inode))
\t\t\treturn;
#endif // #ifdef CONFIG_KSU_SUSFS_SUS_MAP
"""
    if "SUSFS_IS_INODE_OPEN_REDIRECT(inode)" not in region:
        region = replace_once(region, inode_anchor, inode_anchor + "\n\n" + hooks.rstrip(), "task_mmu SUSFS map/open redirect")

    # Insert KSTAT immediately after the inode number is read. This is
    # stable across whitespace and avoids matching the OPEN_REDIRECT fallback.
    kstat_anchor = "\t\tino = inode->i_ino;"
    kstat_hook = """ 
#ifdef CONFIG_KSU_SUSFS_SUS_KSTAT
\t\tsusfs_sus_kstat_spoof_show_map_vma((struct inode *)inode, &dev, &ino);
#endif // #ifdef CONFIG_KSU_SUSFS_SUS_KSTAT"""
    if "susfs_sus_kstat_spoof_show_map_vma((struct inode *)inode" not in region:
        if region.count(kstat_anchor) != 1:
            die(f"task_mmu SUS_KSTAT: expected one inode number assignment, found {region.count(kstat_anchor)}")
        region = region.replace(kstat_anchor, kstat_anchor + "\n" + kstat_hook.lstrip(), 1)

    orig_anchor = "\tstart = vma->vm_start;"
    if "orig_flow:" not in region:
        region = replace_once(region, orig_anchor, "#ifdef CONFIG_KSU_SUSFS_OPEN_REDIRECT\norig_flow:\n#endif // #ifdef CONFIG_KSU_SUSFS_OPEN_REDIRECT\n\n" + orig_anchor, "task_mmu open redirect label")

    output_anchor = "\tshow_vma_header_prefix(m, start, end, flags, pgoff, dev, ino);"
    output = """#ifdef CONFIG_KSU_SUSFS_OPEN_REDIRECT
\tif (spoofed_redirected_name) {
\t\tseq_pad(m, ' ');
\t\tseq_puts(m, spoofed_redirected_name);
\t\tseq_putc(m, '\\n');
\t\tkfree(spoofed_redirected_name);
\t\treturn;
\t}
#endif // #ifdef CONFIG_KSU_SUSFS_OPEN_REDIRECT
"""
    if "if (spoofed_redirected_name)" not in region:
        region = replace_once(region, output_anchor, output_anchor + "\n\n" + output.rstrip(), "task_mmu redirected name output")

    s = s[:start] + region + s[end:]
    p.write_text(s)
    check = p.read_text()
    if "susfs_open_redirect_spoof_show_map_vma" not in check or "SUSFS_IS_INODE_SUS_MAP(inode)" not in check or "susfs_sus_kstat_spoof_show_map_vma((struct inode *)inode" not in check:
        die("task_mmu: SUSFS hooks verification failed")
    (ROOT / "fs/proc/task_mmu.c.rej").unlink(missing_ok=True)
    print("[+] task_mmu.c: SUSFS OPEN_REDIRECT/SUS_MAP/SUS_KSTAT hooks applied")

def fix_stat():
    p = ROOT / "fs/stat.c"
    s = p.read_text()
    if "#include <linux/susfs_def.h>" not in s:
        anchor = "#include <linux/iversion.h>"
        if anchor not in s:
            die("stat: include anchor not found")
        s = s.replace(anchor, anchor + "\n\n#ifdef CONFIG_KSU_SUSFS\n#include <linux/susfs_def.h>\n#include <linux/version.h>\n#endif", 1)

    externs = """#ifdef CONFIG_KSU_SUSFS_SUS_KSTAT
extern void susfs_sus_kstat_spoof_generic_fillattr(struct inode *inode, struct kstat *stat, u32 result_mask);
#endif
#ifdef CONFIG_KSU_SUSFS_SUS_MOUNT
plain mnt prototypeextern u64 susfs_get_non_sus_mnt_id_unique_from_mnt(struct mount *orig_mnt);
#endif
"""
    if "susfs_sus_kstat_spoof_generic_fillattr(struct inode *inode" not in s:
        anchor = '#include "mount.h"'
        s = replace_once(s, anchor, anchor + "\n\n" + externs.rstrip(), "stat SUSFS extern declarations")

    generic_anchor = "\tstat->blocks = inode->i_blocks;"
    if "susfs_sus_kstat_spoof_generic_fillattr(inode, stat, request_mask);" not in s:
        s = replace_once(s, generic_anchor, generic_anchor + "\n#ifdef CONFIG_KSU_SUSFS_SUS_KSTAT\n\tsusfs_sus_kstat_spoof_generic_fillattr(inode, stat, request_mask);\n#endif", "stat generic_fillattr")

    start = s.find("int vfs_getattr_nosec(")
    end = s.find("\nEXPORT_SYMBOL(vfs_getattr_nosec);", start)
    if start < 0 or end < 0:
        die("stat: vfs_getattr_nosec() bounds not found")
    part = s[start:end]
    if "susfs_sus_kstat_spoof_generic_fillattr(inode, stat, request_mask);" not in part:
        call_start = part.find("\tif (inode->i_op->getattr)")
        if call_start < 0:
            die("stat: vfs_getattr_nosec getattr anchor not found")
        call_end = part.find(";", call_start)
        if call_end < 0 or "inode->i_op->getattr" not in part[call_start:call_end]:
            die("stat: vfs_getattr_nosec getattr call is incomplete")
        call_end += 1
        new = """\tif (inode->i_op->getattr)
#ifdef CONFIG_KSU_SUSFS_SUS_KSTAT
\t{
\t\tint err = inode->i_op->getattr(idmap, path, stat,
\t\t\t\t\t    request_mask,
\t\t\t\t\t    query_flags | AT_GETATTR_NOSEC);
\t\tif (!err)
\t\t\tsusfs_sus_kstat_spoof_generic_fillattr(inode, stat, request_mask);
\t\treturn err;
\t}
#else
\t\treturn inode->i_op->getattr(idmap, path, stat,
\t\t\t\t\t    request_mask,
\t\t\t\t\t    query_flags | AT_GETATTR_NOSEC);
#endif"""
        part = part[:call_start] + new + part[call_end:]
    s = s[:start] + part + s[end:]

    start = s.find("static int vfs_statx_path(")
    end = s.find("\nstatic int vfs_statx_fd(", start)
    if start < 0 or end < 0:
        die("stat: vfs_statx_path() bounds not found")
    part = s[start:end]
    kstat_mnt_anchor = "int error = vfs_getattr(path, stat, request_mask, flags);"
    kstat_mnt_hook = """#ifdef CONFIG_KSU_SUSFS_SUS_KSTAT
\tif (stat->result_mask & (STATX_SUS_KSTAT_FUSE | STATX_SUS_KSTAT)) {
\t\tstat->result_mask &= ~(STATX_SUS_KSTAT_FUSE | STATX_SUS_KSTAT);
\t\tif (request_mask & STATX_MNT_ID_UNIQUE) {
\t\t\tstat->mnt_id = susfs_get_non_sus_mnt_id_unique_from_mnt(real_mount(path->mnt));
\t\t\tstat->result_mask |= STATX_MNT_ID_UNIQUE;
\t\t} else {
\t\t\tstat->result_mask |= STATX_MNT_ID;
\t\t}
\t\tgoto bypass_orig_flow;
\t}
#endif // #ifdef CONFIG_KSU_SUSFS_SUS_KSTAT
"""
    if "goto bypass_orig_flow;" not in part:
        if kstat_mnt_anchor not in part:
            die("statx KSTAT mount-id anchor not found")
        part = part.replace(kstat_mnt_anchor, kstat_mnt_anchor + "\n\n" + kstat_mnt_hook.rstrip(), 1)

    old_unique = "\t\tstat->mnt_id = real_mount(path->mnt)->mnt_id_unique;"
    new_unique = """#ifdef CONFIG_KSU_SUSFS_SUS_MOUNT
\t\tif (real_mount(path->mnt)->mnt_id >= DEFAULT_KSU_MNT_ID &&
\t\t\tlikely(susfs_is_current_proc_umounted_app()))
\t\t\tstat->mnt_id = susfs_get_non_sus_mnt_id_unique_from_mnt(real_mount(path->mnt));
\t\telse
\t\t\tstat->mnt_id = real_mount(path->mnt)->mnt_id_unique;
#else
\t\tstat->mnt_id = real_mount(path->mnt)->mnt_id_unique;
#endif // #ifdef CONFIG_KSU_SUSFS_SUS_MOUNT"""
    if "susfs_get_non_sus_mnt_id_unique_from_mnt(real_mount(path->mnt))" not in part:
        part = replace_once(part, old_unique, new_unique, "statx unique mount id")
    # Current Android 16 SUSFS exports only the unique mount-ID translator.
    # Keep the legacy STATX_MNT_ID value unchanged.
    s = s[:start] + part + s[end:]

    p.write_text(s)
    check = p.read_text()
    if "susfs_sus_kstat_spoof_generic_fillattr(inode, stat, request_mask);" not in check or "susfs_get_non_sus_mnt_id_from_mnt(real_mount(path->mnt))" not in check:
        die("stat: SUSFS KSTAT/MOUNT hooks verification failed")
    (ROOT / "fs/stat.c.rej").unlink(missing_ok=True)
    print("[+] stat.c: SUS_KSTAT and SUS_MOUNT hooks applied")

def main():
    if not ROOT.is_dir():
        die("kernel_workspace/common not found")
    if (ROOT / "fs/namespace.c.rej").exists():
        fix_namespace()
    if (ROOT / "fs/proc/task_mmu.c.rej").exists():
        fix_task_mmu()
    if (ROOT / "fs/stat.c.rej").exists():
        fix_stat()
    print("[+] SUSFS rejected hunks repaired")

if __name__ == "__main__":
    main()

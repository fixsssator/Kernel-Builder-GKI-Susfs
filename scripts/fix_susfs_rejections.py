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
    hook = """#ifdef CONFIG_KSU_SUSFS_SUS_MOUNT
\tif (unlikely(is_mnt_ksu_unshared))
\t\tmnt->mnt.mnt_flags |= VFSMOUNT_MNT_FLAGS_KSU_UNSHARED_MNT;
#endif // #ifdef CONFIG_KSU_SUSFS_SUS_MOUNT
"""
    if "VFSMOUNT_MNT_FLAGS_KSU_UNSHARED_MNT" not in s:
        anchor = "\tmnt->mnt.mnt_flags &= ~(MNT_WRITE_HOLD|MNT_MARKED|MNT_INTERNAL);"
        s = replace_once(s, anchor, anchor + "\n\n" + hook.rstrip(), "namespace clone_mnt")
        p.write_text(s)
    if "VFSMOUNT_MNT_FLAGS_KSU_UNSHARED_MNT" not in p.read_text():
        die("namespace SUS_MOUNT hook verification failed")
    (ROOT / "fs/namespace.c.rej").unlink(missing_ok=True)
    print("[+] namespace.c: SUS_MOUNT clone_mnt hook applied")

def fix_task_mmu():
    p = ROOT / "fs/proc/task_mmu.c"
    s = p.read_text()
    sig = "show_map_vma(struct seq_file *m, struct vm_area_struct *vma)"
    start = s.find(sig)
    if start < 0:
        die("task_mmu: show_map_vma() not found")
    end = s.find("\nstatic ", start + len(sig))
    if end < 0:
        end = len(s)
    region = s[start:end]
    open_redirect = """#ifdef CONFIG_KSU_SUSFS_OPEN_REDIRECT
\t\tif (SUSFS_IS_INODE_OPEN_REDIRECT(inode)) {
\t\t\tchar *spoofed_redirected_name = NULL;
\t\t\tint srcu_idx = srcu_read_lock(&susfs_srcu_open_redirect);
\t\t\tint ret = susfs_open_redirect_spoof_show_map_vma_srcu((struct inode *)inode, &ino, &dev, &spoofed_redirected_name);
\t\t\tif (!ret) {
\t\t\t\tpgoff = ((loff_t)vma->vm_pgoff) << PAGE_SHIFT;
\t\t\t\tstart = vma->vm_start;
\t\t\t\tend = VMA_PAD_START(vma);
\t\t\t\tif (flags & __VM_NO_COMPAT) {
\t\t\t\t\tsrcu_read_unlock(&susfs_srcu_open_redirect, srcu_idx);
\t\t\t\t\treturn;
\t\t\t\t}
\t\t\t\t__fold_filemap_fixup_entry(&((struct proc_maps_private *)m->private)->iter, &end);
\t\t\t\tshow_vma_header_prefix(m, start, end, flags, pgoff, dev, ino);
\t\t\t\tseq_pad(m, ' ');
\t\t\t\tif (spoofed_redirected_name)
\t\t\t\t\tseq_puts(m, spoofed_redirected_name);
\t\t\t\tseq_putc(m, '\n');
\t\t\t\tsrcu_read_unlock(&susfs_srcu_open_redirect, srcu_idx);
\t\t\t\treturn;
\t\t\t}
\t\t\tsrcu_read_unlock(&susfs_srcu_open_redirect, srcu_idx);
\t\t}
#endif // #ifdef CONFIG_KSU_SUSFS_OPEN_REDIRECT
#ifdef CONFIG_KSU_SUSFS_SUS_MAP
\t\tif (SUSFS_IS_INODE_SUS_MAP(inode))
\t\t\treturn;
#endif // #ifdef CONFIG_KSU_SUSFS_SUS_MAP
"""
    inode_anchor = "\t\tconst struct inode *inode = file_user_inode(vma->vm_file);"
    if "SUSFS_IS_INODE_OPEN_REDIRECT(inode)" not in region:
        if region.count(inode_anchor) != 1:
            die("task_mmu: expected unique file_user_inode() anchor in show_map_vma")
        region = region.replace(inode_anchor, inode_anchor + "\n" + open_redirect.rstrip(), 1)
    kstat = """#ifdef CONFIG_KSU_SUSFS_SUS_KSTAT
\t\tsusfs_sus_kstat_spoof_show_map_vma((struct inode *)inode, &dev, &ino);
#endif // #ifdef CONFIG_KSU_SUSFS_SUS_KSTAT
"""
    pgoff = ("\t\tdev = inode->i_sb->s_dev;\n"
             "\t\tino = inode->i_ino;\n"
             "\t\tpgoff = ((loff_t)vma->vm_pgoff) << PAGE_SHIFT;")
    if "susfs_sus_kstat_spoof_show_map_vma" not in region:
        if region.count(pgoff) != 1:
            die("task_mmu: expected unique inode metadata anchor in show_map_vma")
        region = region.replace(pgoff, pgoff + "\n" + kstat.rstrip(), 1)
    s = s[:start] + region + s[end:]
    p.write_text(s)
    check = p.read_text()
    if "SUSFS_IS_INODE_OPEN_REDIRECT(inode)" not in check or "susfs_sus_kstat_spoof_show_map_vma" not in check:
        die("task_mmu: hook verification failed")
    (ROOT / "fs/proc/task_mmu.c.rej").unlink(missing_ok=True)
    print("[+] task_mmu.c: OPEN_REDIRECT / SUS_MAP / SUS_KSTAT hooks applied")

def fix_stat():
    p = ROOT / "fs/stat.c"
    s = p.read_text()
    # SUS_KSTAT request tagging before filesystem getattr.
    pre = """#ifdef CONFIG_KSU_SUSFS_SUS_KSTAT
\tif (susfs_is_current_app_uid()) {
\t\tbool is_fuse = false;
\t\tif (susfs_is_inode_sus_kstat(d_backing_inode(path->dentry), &is_fuse)) {
\t\t\tstat->mnt_id = real_mount(path->mnt)->mnt_id;
\t\t\tif (is_fuse)
\t\t\t\tstat->result_mask |= STATX_SUS_KSTAT_FUSE;
\t\t\telse
\t\t\t\tstat->result_mask |= STATX_SUS_KSTAT;
\t\t}
\t}
#endif // #ifdef CONFIG_KSU_SUSFS_SUS_KSTAT
"""
    if "susfs_is_inode_sus_kstat(d_backing_inode(path->dentry)" not in s:
        anchor = "\tidmap = mnt_idmap(path->mnt);"
        s = replace_once(s, anchor, anchor + "\n" + pre.rstrip(), "stat vfs_getattr_nosec prelude")

    # Replace the stock getattr fast path with the SUS_KSTAT-aware equivalent.
    pattern = re.compile(
        r"(?m)^(\t*)if \(inode->i_op->getattr\)\n"
        r"\1\treturn inode->i_op->getattr\(idmap, path, stat,\n"
        r"\1\t\t\t\t\t    request_mask,\n"
        r"\1\t\t\t\t\t    query_flags \| AT_GETATTR_NOSEC\);"
    )
    if "susfs_sus_kstat_spoof_generic_fillattr(inode, stat, STATX_SUS_KSTAT)" not in s:
        m = pattern.search(s)
        if not m:
            # Accept spacing variants, but only within vfs_getattr_nosec().
            a = s.find("int vfs_getattr_nosec(")
            b = s.find("\n}", a)
            part = s[a:b]
            m2 = re.search(r"(?ms)^(\t*)if \(inode->i_op->getattr\)\n(.*?AT_GETATTR_NOSEC\);", part)
            if not m2:
                die("stat: cannot locate vfs_getattr_nosec getattr fast path")
            indent = m2.group(1)
            original = m2.group(0)
            start = a + m2.start()
        else:
            indent = m.group(1)
            original = m.group(0)
            start = m.start()
        replacement = f"""{indent}if (inode->i_op->getattr)
{indent}{{
{indent}\tint err = inode->i_op->getattr(idmap, path, stat,
{indent}\t\t\t\t\t\trequest_mask,
{indent}\t\t\t\t\t\tquery_flags | AT_GETATTR_NOSEC);
{indent}\tif (!err) {{
{indent}\t\tif (stat->result_mask & STATX_SUS_KSTAT) {{
{indent}\t\t\tsusfs_sus_kstat_spoof_generic_fillattr(inode, stat, STATX_SUS_KSTAT);
{indent}\t\t\treturn err;
{indent}\t\t}}
{indent}\t\tif (stat->result_mask & STATX_SUS_KSTAT_FUSE) {{
{indent}\t\t\tsusfs_sus_kstat_spoof_generic_fillattr(inode, stat, STATX_SUS_KSTAT_FUSE);
{indent}\t\t\treturn err;
{indent}\t\t}}
{indent}\t}}
{indent}\treturn err;
{indent}}}
{indent}if (stat->result_mask & STATX_SUS_KSTAT) {{
{indent}\tgeneric_fillattr(idmap, request_mask, inode, stat);
{indent}\tsusfs_sus_kstat_spoof_generic_fillattr(inode, stat, STATX_SUS_KSTAT);
{indent}\treturn 0;
{indent}}}
{indent}if (stat->result_mask & STATX_SUS_KSTAT_FUSE) {{
{indent}\tgeneric_fillattr(idmap, request_mask, inode, stat);
{indent}\tsusfs_sus_kstat_spoof_generic_fillattr(inode, stat, STATX_SUS_KSTAT_FUSE);
{indent}\treturn 0;
{indent}}}"""
        s = s[:start] + replacement + s[start + len(original):]

    post = """#ifdef CONFIG_KSU_SUSFS_SUS_KSTAT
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
    if "susfs_get_non_sus_mnt_id_unique_from_mnt(real_mount(path->mnt))" not in s:
        anchor = "\tint error = vfs_getattr(path, stat, request_mask, flags);"
        s = replace_once(s, anchor, anchor + "\n\n" + post.rstrip(), "stat vfs_statx_path")
    label_anchor = "\tif (path_mounted(path))"
    if "bypass_orig_flow:" not in s:
        s = replace_once(s, label_anchor, "\nbypass_orig_flow:\n" + label_anchor, "statx bypass label")
    p.write_text(s)
    check = p.read_text()
    if "susfs_get_non_sus_mnt_id_unique_from_mnt(real_mount(path->mnt))" not in check or "susfs_is_inode_sus_kstat(d_backing_inode(path->dentry)" not in check:
        die("stat: SUS_KSTAT verification failed")
    (ROOT / "fs/stat.c.rej").unlink(missing_ok=True)
    print("[+] stat.c: SUS_KSTAT getattr/statx hooks applied")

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

"""Lock-free read-only Git probing, worktree fingerprinting, and branch liveness checks."""

from __future__ import annotations

import hashlib
import os
import re
import shlex
import subprocess
from pathlib import Path
from typing import Any, Literal, Mapping, Sequence

from codex_handoff.redact import redact_secrets, sanitize_untrusted_meta, truncate_utf8_bytes

BranchCheckResult = Literal["exists", "deleted", "unborn_or_active", "error"]
_GIT_OID_RE = re.compile(r"^[0-9a-f]{40}(?:[0-9a-f]{24})?$")

_SCRUBBED_GIT_ENV_KEYS = (
    "GIT_DIR",
    "GIT_WORK_TREE",
    "GIT_INDEX_FILE",
    "GIT_COMMON_DIR",
    "GIT_OBJECT_DIRECTORY",
    "GIT_ALTERNATE_OBJECT_DIRECTORIES",
)


def _clean_git_env() -> dict[str, str]:
    env = {k: v for k, v in os.environ.items() if k not in _SCRUBBED_GIT_ENV_KEYS}
    env["GIT_OPTIONAL_LOCKS"] = "0"
    env["GIT_TERMINAL_PROMPT"] = "0"
    env["LC_ALL"] = "C"
    return env


def run_git_readonly(
    cwd: str | Path,
    args: Sequence[str],
    *,
    timeout: float = 3.0,
) -> subprocess.CompletedProcess[bytes]:
    return subprocess.run(
        ["git", "-C", str(cwd), *args],
        shell=False,
        capture_output=True,
        env=_clean_git_env(),
        timeout=timeout,
        check=False,
    )


def _decode_line(raw: bytes) -> str:
    return raw.decode("utf-8", errors="replace").strip()


def _detect_sequencer_state(git_dir: Path) -> str | None:
    if (git_dir / "rebase-merge").exists() or (git_dir / "rebase-apply").exists():
        return "rebase"
    if (git_dir / "MERGE_HEAD").exists():
        return "merge"
    if (git_dir / "CHERRY_PICK_HEAD").exists():
        return "cherry-pick"
    if (git_dir / "REVERT_HEAD").exists():
        return "revert"
    return None


def _hash_working_file(repo_root: Path, rel_path: str) -> str:
    target = repo_root / rel_path
    try:
        st = os.lstat(target)
    except OSError:
        return "missing"
    h = hashlib.sha256()
    h.update(f"mode:{st.st_mode}:size:{st.st_size}:".encode("utf-8"))
    if os.path.isfile(target) and not os.path.islink(target) and st.st_size <= 512 * 1024:
        try:
            h.update(target.read_bytes())
        except OSError:
            h.update(f"mtime:{st.st_mtime_ns}".encode("utf-8"))
    else:
        h.update(f"mtime:{st.st_mtime_ns}".encode("utf-8"))
    return h.hexdigest()[:16]


def _parse_porcelain_v2_z(
    raw: bytes,
    repo_root: Path,
    max_per_bucket: int,
) -> tuple[dict[str, Any], dict[str, Any], str, bool, int]:
    staged: list[str] = []
    unstaged: list[str] = []
    untracked: list[str] = []
    file_digests: dict[str, Any] = {}
    all_entry_sigs: list[tuple[str, str]] = []
    total_entries = 0

    tokens = raw.split(b"\x00")
    idx = 0
    while idx < len(tokens):
        entry = tokens[idx]
        idx += 1
        if len(entry) < 3:
            continue
        rec_type = entry[:2]
        raw_path = ""
        xy = "  "
        index_oid = "none"

        if rec_type == b"? ":
            xy = "??"
            raw_path = entry[2:].decode("utf-8", errors="replace")
            index_oid = "untracked"
        elif rec_type == b"1 ":
            parts = entry.split(b" ", 8)
            if len(parts) < 9:
                continue
            xy = parts[1].decode("ascii", errors="replace")
            index_oid = parts[7].decode("ascii", errors="replace")
            raw_path = parts[8].decode("utf-8", errors="replace")
        elif rec_type == b"2 ":
            parts = entry.split(b" ", 9)
            if len(parts) < 10:
                continue
            xy = parts[1].decode("ascii", errors="replace")
            index_oid = parts[7].decode("ascii", errors="replace")
            raw_path = parts[9].decode("utf-8", errors="replace")
            # Consume NUL-delimited origPath token
            if idx < len(tokens):
                idx += 1
        elif rec_type == b"u ":
            parts = entry.split(b" ", 10)
            if len(parts) < 11:
                continue
            xy = parts[1].decode("ascii", errors="replace")
            h1 = parts[7].decode("ascii", errors="replace")
            h2 = parts[8].decode("ascii", errors="replace")
            h3 = parts[9].decode("ascii", errors="replace")
            index_oid = f"{h1}:{h2}:{h3}"
            raw_path = parts[10].decode("utf-8", errors="replace")
        else:
            continue

        total_entries += 1
        clean_path = sanitize_untrusted_meta(redact_secrets(raw_path), max_chars=300)
        if xy == "??":
            untracked.append(clean_path)
        else:
            if len(xy) >= 1 and xy[0] not in (".", " ", "?"):
                staged.append(clean_path)
            if len(xy) >= 2 and xy[1] not in (".", " ", "?"):
                unstaged.append(clean_path)

        path_key = hashlib.sha256(
            raw_path.encode("utf-8", errors="surrogateescape")
        ).hexdigest()[:16]
        if total_entries <= 5000:
            wt_hash = _hash_working_file(repo_root, raw_path)
            entry_sig = f"{xy}:idx={index_oid}:wt={wt_hash}"
            all_entry_sigs.append((path_key, entry_sig))
            if len(file_digests) < 200:
                file_digests[path_key] = {
                    "path": clean_path,
                    "sig": entry_sig,
                }

    digests_truncated = total_entries > 200
    fp_hasher = hashlib.sha256()
    fp_hasher.update(raw)
    for k, sig_val in sorted(all_entry_sigs):
        fp_hasher.update(f"{k}={sig_val}\n".encode("utf-8"))

    dirty = {
        "staged": staged[:max_per_bucket],
        "unstaged": unstaged[:max_per_bucket],
        "untracked": untracked[:max_per_bucket],
        "counts": {
            "staged": len(staged),
            "unstaged": len(unstaged),
            "untracked": len(untracked),
        },
    }
    return dirty, file_digests, fp_hasher.hexdigest()[:24], digests_truncated, total_entries


def _extract_compact_hunks(diff_raw: bytes, max_bytes: int) -> str:
    text = diff_raw.decode("utf-8", errors="replace")
    kept: list[str] = []
    for line in text.splitlines():
        if line.startswith("diff --git "):
            kept.append(sanitize_untrusted_meta(redact_secrets(line), max_chars=240))
        elif line.startswith("@@ "):
            kept.append(sanitize_untrusted_meta(redact_secrets(line), max_chars=240))
    joined = "\n".join(kept)
    return truncate_utf8_bytes(joined, max_bytes)


def compute_branch_id_from_ref(raw_ref_or_branch: str) -> str | None:
    cleaned = sanitize_untrusted_meta(raw_ref_or_branch, max_chars=4096)
    if not cleaned or "[REDACTED]" in cleaned:
        return None
    full_ref = cleaned if cleaned.startswith("refs/") else f"refs/heads/{cleaned}"
    return "ref:" + hashlib.sha256(full_ref.encode("utf-8")).hexdigest()[:24]


def _has_dot_git_ancestor(cwd_path: Path) -> bool:
    try:
        resolved = cwd_path.resolve()
    except OSError:
        resolved = cwd_path
    for cand in (resolved, *resolved.parents):
        try:
            if (cand / ".git").exists():
                return True
        except OSError:
            continue
    return False


def collect_git_facts(
    cwd: str | Path,
    *,
    max_dirty_per_bucket: int = 50,
    max_hunk_bytes: int = 3072,
) -> dict[str, Any]:
    cwd_path = Path(cwd)
    empty_facts: dict[str, Any] = {
        "is_git_repo": False,
        "git_probe_status": "non_repo",
        "toplevel": None,
        "git_common_dir": None,
        "superproject_root": None,
        "is_detached": False,
        "branch": None,
        "branch_ref": None,
        "branch_id": None,
        "head_commit": None,
        "sequencer_state": None,
        "worktree_fingerprint": None,
        "dirty_files": {
            "staged": [],
            "unstaged": [],
            "untracked": [],
            "counts": {"staged": 0, "unstaged": 0, "untracked": 0},
        },
        "file_digests": {},
        "file_digests_truncated": False,
        "file_digests_total": 0,
        "diff_stat": "",
        "diff_hunks": "",
    }
    if not cwd_path.exists():
        return empty_facts

    try:
        probe = run_git_readonly(
            cwd_path,
            ["rev-parse", "--show-toplevel", "--git-dir", "--git-common-dir"],
        )
    except (OSError, subprocess.SubprocessError):
        err_facts = dict(empty_facts)
        err_facts["git_probe_status"] = "probe_error"
        return err_facts

    if probe.returncode != 0:
        if _has_dot_git_ancestor(cwd_path):
            err_facts = dict(empty_facts)
            err_facts["git_probe_status"] = "probe_error"
            return err_facts
        return empty_facts

    lines = probe.stdout.decode("utf-8", errors="replace").splitlines()
    if len(lines) < 3:
        err_facts = dict(empty_facts)
        err_facts["git_probe_status"] = "probe_error"
        return err_facts

    toplevel = Path(lines[0].strip()).resolve()
    raw_git_dir = Path(lines[1].strip())
    git_dir = (raw_git_dir if raw_git_dir.is_absolute() else (cwd_path / raw_git_dir)).resolve()
    raw_common = Path(lines[2].strip())
    common_dir = (raw_common if raw_common.is_absolute() else (cwd_path / raw_common)).resolve()

    super_proc = run_git_readonly(cwd_path, ["rev-parse", "--show-superproject-working-tree"])
    super_raw = _decode_line(super_proc.stdout) if super_proc.returncode == 0 else ""
    super_root = str(Path(super_raw).resolve()) if super_raw else None

    sym = run_git_readonly(cwd_path, ["symbolic-ref", "--quiet", "HEAD"])
    branch_ref: str | None = None
    unredacted_ref: str | None = None
    if sym.returncode == 0:
        is_detached = False
        raw_ref = _decode_line(sym.stdout)
        unredacted_ref = sanitize_untrusted_meta(raw_ref, max_chars=4096)
        short_raw = (
            unredacted_ref[len("refs/heads/") :]
            if unredacted_ref.startswith("refs/heads/")
            else unredacted_ref
        )
        branch_id = "ref:" + hashlib.sha256(unredacted_ref.encode("utf-8")).hexdigest()[:24]
        branch = redact_secrets(short_raw)
        branch_ref = redact_secrets(unredacted_ref)
    else:
        is_detached = True
        branch_id = "detached"
        branch = "DETACHED"

    head_proc = run_git_readonly(cwd_path, ["rev-parse", "--verify", "--quiet", "HEAD"])
    head_sha: str | None = None
    probe_status = "ok"
    if head_proc.returncode == 0:
        cand_sha = _decode_line(head_proc.stdout).lower()
        if _GIT_OID_RE.match(cand_sha):
            head_sha = cand_sha
        else:
            probe_status = "probe_error"
    else:
        if sym.returncode == 0 and unredacted_ref:
            ref_chk = run_git_readonly(
                cwd_path, ["for-each-ref", "--format=%(refname)", unredacted_ref]
            )
            if ref_chk.returncode == 0 and not _decode_line(ref_chk.stdout):
                probe_status = "unborn"
            else:
                probe_status = "probe_error"
        else:
            probe_status = "probe_error"

    sequencer_state = _detect_sequencer_state(git_dir)

    status_proc = run_git_readonly(cwd_path, ["status", "--porcelain=v2", "-z", "-uall"])
    if status_proc.returncode != 0:
        probe_status = "probe_error"
    dirty_files, file_digests, fingerprint, digests_truncated, digests_total = _parse_porcelain_v2_z(
        status_proc.stdout if status_proc.returncode == 0 else b"",
        toplevel,
        max_dirty_per_bucket,
    )

    if head_sha:
        stat_proc = run_git_readonly(cwd_path, ["diff", "HEAD", "--stat"])
        hunk_proc = run_git_readonly(cwd_path, ["diff", "HEAD", "--unified=0"])
    else:
        stat_proc = run_git_readonly(cwd_path, ["diff", "--stat"])
        hunk_proc = run_git_readonly(cwd_path, ["diff", "--unified=0"])

    diff_stat = truncate_utf8_bytes(
        redact_secrets(stat_proc.stdout.decode("utf-8", errors="replace").strip()),
        2048,
    )
    diff_hunks = redact_secrets(
        _extract_compact_hunks(
            hunk_proc.stdout if hunk_proc.returncode == 0 else b"",
            max_hunk_bytes,
        )
    )

    return {
        "is_git_repo": True,
        "git_probe_status": probe_status,
        "toplevel": str(toplevel),
        "git_common_dir": str(common_dir),
        "superproject_root": super_root,
        "is_detached": is_detached,
        "branch": branch,
        "branch_ref": branch_ref,
        "branch_id": branch_id,
        "head_commit": head_sha,
        "sequencer_state": sequencer_state,
        "worktree_fingerprint": fingerprint,
        "dirty_files": dirty_files,
        "file_digests": file_digests,
        "file_digests_truncated": digests_truncated,
        "file_digests_total": digests_total,
        "diff_stat": diff_stat,
        "diff_hunks": diff_hunks,
    }


def _extract_digest_pair(key: str, raw_entry: Any) -> tuple[str, str]:
    if isinstance(raw_entry, Mapping):
        disp = redact_secrets(str(raw_entry.get("path") or key))
        sig = str(raw_entry.get("sig") or "")
        return disp, sig
    return redact_secrets(str(key)), str(raw_entry or "")


def compute_drift_files(
    saved_git_facts: Mapping[str, Any],
    live_git_facts: Mapping[str, Any],
) -> list[str]:
    saved_digests = saved_git_facts.get("file_digests")
    live_digests = live_git_facts.get("file_digests")
    if not isinstance(saved_digests, Mapping) or not isinstance(live_digests, Mapping):
        return []
    changed: set[str] = set()
    for path_key in set(saved_digests.keys()) | set(live_digests.keys()):
        in_saved = path_key in saved_digests
        in_live = path_key in live_digests
        s_disp, s_sig = _extract_digest_pair(str(path_key), saved_digests.get(path_key))
        l_disp, l_sig = _extract_digest_pair(str(path_key), live_digests.get(path_key))
        if not in_saved:
            changed.add(l_disp)
        elif not in_live:
            changed.add(s_disp)
        elif s_sig != l_sig:
            changed.add(l_disp or s_disp)
    result = sorted(changed)
    if (
        saved_git_facts.get("file_digests_truncated")
        or live_git_facts.get("file_digests_truncated")
    ) and saved_git_facts.get("worktree_fingerprint") != live_git_facts.get("worktree_fingerprint"):
        max_total = max(
            int(saved_git_facts.get("file_digests_total") or 0),
            int(live_git_facts.get("file_digests_total") or 0),
        )
        result.append(f"(摘要覆盖前 200 项，工作区共 {max_total} 项脏文件)")
    return result


def check_branch_liveness(
    canonical_root: str | Path,
    branch: str | None,
    head_commit: str | None,
    *,
    branch_ref: str | None = None,
    branch_id: str | None = None,
    is_detached: bool = False,
) -> BranchCheckResult:
    root_path = Path(canonical_root)
    if not root_path.exists():
        return "error"
    try:
        git_check = run_git_readonly(root_path, ["rev-parse", "--git-dir"])
    except (OSError, subprocess.SubprocessError):
        return "error"
    if git_check.returncode != 0:
        return "error"

    if is_detached or not branch or (branch == "DETACHED" and not branch_ref) or head_commit is None:
        return "unborn_or_active"
    if branch.startswith("-") or (branch_ref and branch_ref.startswith("-")):
        return "error"

    ref_name = branch_ref if (branch_ref and branch_ref.startswith("refs/")) else f"refs/heads/{branch}"
    if "[REDACTED]" in ref_name:
        if not (branch_id and branch_id.startswith("ref:")):
            return "error"
        all_proc = run_git_readonly(root_path, ["for-each-ref", "--format=%(refname)", "refs/heads/"])
        if all_proc.returncode != 0:
            return "error"
        for line in all_proc.stdout.decode("utf-8", errors="replace").splitlines():
            cand_id = compute_branch_id_from_ref(line.strip())
            if cand_id == branch_id:
                return "exists"
        sym = run_git_readonly(root_path, ["symbolic-ref", "--quiet", "HEAD"])
        if sym.returncode == 0:
            if compute_branch_id_from_ref(_decode_line(sym.stdout)) == branch_id:
                return "unborn_or_active"
        return "deleted"

    ref_proc = run_git_readonly(
        root_path,
        ["for-each-ref", "--format=%(refname)", ref_name],
    )
    if ref_proc.returncode != 0:
        return "error"
    matched = [line.strip() for line in ref_proc.stdout.decode("utf-8", errors="replace").splitlines()]
    if ref_name in matched:
        return "exists"

    sym = run_git_readonly(root_path, ["symbolic-ref", "--quiet", "HEAD"])
    if sym.returncode == 0 and _decode_line(sym.stdout) == ref_name:
        return "unborn_or_active"

    return "deleted"


def is_commit_reachable(canonical_root: str | Path, commit_sha: str) -> bool:
    if not commit_sha or commit_sha.startswith("-"):
        return False
    try:
        proc = run_git_readonly(
            canonical_root,
            ["cat-file", "-e", f"{commit_sha}^{{commit}}"],
        )
    except (OSError, subprocess.SubprocessError):
        return True
    return proc.returncode == 0

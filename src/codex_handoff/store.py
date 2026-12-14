"""Atomic .md -> .json -> index.json dual-state store, two-phase lease machine, and split-pool GC."""

from __future__ import annotations

import json
import os
import re
import subprocess
import time
from pathlib import Path
from typing import Any, Callable, Mapping

from codex_handoff.git_probe import (
    check_branch_liveness,
    collect_git_facts,
    compute_branch_id_from_ref,
    compute_drift_files,
    is_commit_reachable,
    run_git_readonly,
)
from codex_handoff.lock import LockTimeoutError, acquire_hierarchy, file_lock
from codex_handoff.paths import (
    INDEX_DIRTY_FILENAME,
    WorkspaceIdentity,
    atomic_write_text,
    ensure_private_subdir,
    ensure_secure_dir,
    is_managed_monitor_file,
    is_valid_workspace_id,
    iter_managed_temp_files,
    resolve_codex_home,
    resolve_workspace_identity,
    validate_data_dir_safety,
    verify_managed_subpath,
)
from codex_handoff.redact import redact_secrets, redact_structure, sanitize_untrusted_meta
from codex_handoff.renderer import decorate_for_injection, render_packet_markdown
from codex_handoff.schema import (
    VALID_PACKET_STATUSES,
    validate_and_normalize_cognition,
    validate_backup_context,
    validate_packet_record,
)
from codex_handoff.transcript import (
    extract_anchor_and_backup_context,
    extract_backup_context,
    extract_transcript_anchor,
    has_user_message_since,
    resolve_session_binding,
)

_CONSUMED_POOL_CAP = 10
_ARCHIVE_POOL_CAP = 15
_BACKUP_POOL_CAP = 5
_DRAFT_TTL_SECONDS = 24 * 3600
_MONITOR_TTL_SECONDS = 7 * 86400
_TMP_TTL_SECONDS = 3600
_BACKUP_DEDUP_WINDOW_SECONDS = 10.0


class CrossWorkspaceClaimError(PermissionError):
    """Raised when claiming a packet belonging to an unrelated repository without override."""


class BranchDriftError(ValueError):
    """Raised when the working branch changed between prepare and commit."""


def _safe_monitor_stem(session_id: str) -> str:
    cleaned = re.sub(r"[^A-Za-z0-9._-]+", "_", session_id.strip())[:120]
    return cleaned or "unknown_session"


def _packet_title(packet: Mapping[str, Any]) -> str:
    cognition = packet.get("cognition")
    if isinstance(cognition, Mapping) and isinstance(cognition.get("title"), str):
        return redact_secrets(cognition["title"])
    bctx = packet.get("backup_context")
    if isinstance(bctx, Mapping) and isinstance(bctx.get("title"), str):
        return redact_secrets(bctx["title"])
    return "(draft)"


def _is_git_detached(git: Mapping[str, Any]) -> bool:
    if "is_detached" in git:
        return bool(git.get("is_detached"))
    return git.get("branch") == "DETACHED" and not git.get("branch_ref")


def _derive_git_branch_id(git: Mapping[str, Any]) -> str | None:
    if not git.get("is_git_repo") or git.get("git_probe_status") == "probe_error":
        return None
    if _is_git_detached(git):
        return "detached"
    existing_id = git.get("branch_id")
    if isinstance(existing_id, str) and existing_id:
        return existing_id
    raw_ref = git.get("branch_ref")
    if isinstance(raw_ref, str) and raw_ref.strip():
        derived = compute_branch_id_from_ref(raw_ref)
        if derived is not None:
            return derived
    raw_branch = git.get("branch")
    if isinstance(raw_branch, str) and raw_branch.strip():
        return compute_branch_id_from_ref(raw_branch)
    return None


def _scrub_packet_record(packet: Mapping[str, Any]) -> dict[str, Any]:
    out = dict(packet)
    if isinstance(out.get("cognition"), Mapping):
        out["cognition"] = redact_structure(out["cognition"])
    if isinstance(out.get("backup_context"), Mapping):
        out["backup_context"] = redact_structure(out["backup_context"])
    hf_raw = out.get("hard_facts")
    if isinstance(hf_raw, Mapping):
        hf = dict(hf_raw)
        if hf.get("transcript_anchor") is not None:
            hf["transcript_anchor"] = redact_structure(hf["transcript_anchor"])
        git_raw = hf.get("git")
        if isinstance(git_raw, Mapping):
            git = dict(git_raw)
            if git.get("is_git_repo") and git.get("git_probe_status") != "probe_error":
                det = _is_git_detached(git)
                git["is_detached"] = det
                derived_bid = _derive_git_branch_id(git)
                if derived_bid is not None:
                    git["branch_id"] = derived_bid
            for gkey in (
                "toplevel",
                "branch",
                "branch_ref",
                "dirty_files",
                "file_digests",
                "diff_stat",
                "diff_hunks",
            ):
                if gkey in git and git[gkey] is not None:
                    git[gkey] = redact_structure(git[gkey])
            hf["git"] = git
        out["hard_facts"] = hf
    return out


def _same_git_branch(git_a: Mapping[str, Any], git_b: Mapping[str, Any]) -> bool:
    id_a = _derive_git_branch_id(git_a)
    id_b = _derive_git_branch_id(git_b)
    return bool(id_a and id_b and id_a == id_b)


def _index_entry_from_packet(packet: Mapping[str, Any]) -> dict[str, Any]:
    hf = packet.get("hard_facts") if isinstance(packet.get("hard_facts"), Mapping) else {}
    git = hf.get("git") if isinstance(hf.get("git"), Mapping) else {}
    raw_branch = git.get("branch")
    safe_branch = redact_secrets(str(raw_branch)) if isinstance(raw_branch, str) else None
    return {
        "handoff_id": str(packet["handoff_id"]).lower(),
        "workspace_id": str(packet["workspace_id"]),
        "canonical_root": str(hf.get("canonical_root") or ""),
        "status": str(packet["status"]),
        "branch": safe_branch,
        "head_commit": git.get("head_commit"),
        "title": _packet_title(packet),
        "created_at": float(packet.get("created_at") or 0.0),
        "updated_at": float(packet.get("updated_at") or 0.0),
        "leased_by_session": packet.get("leased_by_session"),
        "lease_flushed": bool(packet.get("lease_flushed", True)),
    }


class HandoffStore:
    def __init__(
        self,
        data_dir: Path,
        *,
        lock_timeout_ms: int = 2000,
        env: Mapping[str, str] | None = None,
    ) -> None:
        self.data_dir = Path(data_dir).expanduser().resolve()
        self.lock_timeout_ms = lock_timeout_ms
        self._env = os.environ if env is None else env
        self._last_ts = 0.0

    def _monotonic_epoch(self) -> float:
        now = time.time()
        if now <= self._last_ts:
            now = self._last_ts + 1e-6
        self._last_ts = now
        return now

    @property
    def _index_path(self) -> Path:
        return self.data_dir / "index.json"

    @property
    def _index_dirty_path(self) -> Path:
        return self.data_dir / INDEX_DIRTY_FILENAME

    def _mark_index_dirty_unlocked(self) -> None:
        ensure_secure_dir(self.data_dir)
        dirty_path = verify_managed_subpath(self.data_dir, self._index_dirty_path)
        flags = os.O_WRONLY | os.O_CREAT | os.O_TRUNC | getattr(os, "O_NOFOLLOW", 0)
        fd = os.open(str(dirty_path), flags, 0o600)
        try:
            if os.name != "nt":
                try:
                    os.fchmod(fd, 0o600)
                except OSError:
                    pass
            os.write(fd, b"1\n")
        finally:
            os.close(fd)

    def _clear_index_dirty_unlocked(self) -> None:
        try:
            self._index_dirty_path.unlink(missing_ok=True)
        except OSError:
            pass

    def _workspace_dir(self, workspace_id: str) -> Path:
        return self.data_dir / "workspaces" / workspace_id

    def _packets_dir(self, workspace_id: str) -> Path:
        return self._workspace_dir(workspace_id) / "packets"

    def _monitor_path(self, session_id: str) -> Path:
        return self.data_dir / "monitors" / f"{_safe_monitor_stem(session_id)}.json"

    def _monitor_lock_path(self, session_id: str) -> Path:
        return self.data_dir / "monitors" / f".{_safe_monitor_stem(session_id)}.lock"

    def has_any_active_packets_fast(self) -> bool:
        """Lock-free <1ms check of index.json for pending/leased entries; True on corrupt/desynced state."""
        if self._index_dirty_path.exists():
            return True
        idx_path = self._index_path
        if not idx_path.exists():
            ws_root = self.data_dir / "workspaces"
            return ws_root.is_dir()
        try:
            raw = idx_path.read_text(encoding="utf-8")
            parsed = json.loads(raw)
        except (OSError, ValueError):
            return True
        if not isinstance(parsed, Mapping):
            return True
        packets = parsed.get("packets")
        if not isinstance(packets, Mapping):
            return True
        for entry in packets.values():
            if not isinstance(entry, Mapping):
                return True
            if entry.get("status") in ("pending", "leased"):
                return True
        return False

    def read_monitor(self, session_id: str) -> dict[str, Any]:
        if not session_id or not session_id.strip():
            return {}
        try:
            mpath = verify_managed_subpath(self.data_dir, self._monitor_path(session_id))
        except ValueError:
            return {}
        if not mpath.is_file():
            return {}
        try:
            loaded = json.loads(mpath.read_text(encoding="utf-8"))
            return loaded if isinstance(loaded, dict) else {}
        except (OSError, ValueError):
            return {}

    def _write_monitor_unlocked(self, session_id: str, state: Mapping[str, Any]) -> dict[str, Any]:
        clean_state = dict(state)
        raw_failed = clean_state.get("last_failed_cmd")
        if isinstance(raw_failed, str) and raw_failed and not raw_failed.startswith("sha256:"):
            clean_state["last_failed_cmd"] = redact_secrets(raw_failed)
        mpath = verify_managed_subpath(self.data_dir, self._monitor_path(session_id))
        ensure_private_subdir(mpath.parent, root_dir=self.data_dir)
        atomic_write_text(mpath, json.dumps(clean_state, ensure_ascii=False, indent=2) + "\n")
        return clean_state

    def write_monitor(self, session_id: str, state: Mapping[str, Any]) -> None:
        if not session_id or not session_id.strip():
            return
        ensure_secure_dir(self.data_dir)
        lpath = verify_managed_subpath(self.data_dir, self._monitor_lock_path(session_id))
        with file_lock(lpath, timeout_ms=self.lock_timeout_ms, root_dir=self.data_dir):
            self._write_monitor_unlocked(session_id, state)

    def update_monitor(
        self,
        session_id: str,
        mutator: Callable[[dict[str, Any]], Mapping[str, Any]],
    ) -> dict[str, Any]:
        if not session_id or not session_id.strip():
            return {}
        ensure_secure_dir(self.data_dir)
        lpath = verify_managed_subpath(self.data_dir, self._monitor_lock_path(session_id))
        with file_lock(lpath, timeout_ms=self.lock_timeout_ms, root_dir=self.data_dir):
            cur = self.read_monitor(session_id)
            updated = mutator(cur)
            return self._write_monitor_unlocked(session_id, updated)

    def _parse_validated_packet_text(
        self,
        raw_text: str,
        *,
        expected_workspace_id: str | None = None,
    ) -> dict[str, Any] | None:
        try:
            loaded = json.loads(raw_text)
        except ValueError:
            return None
        if not isinstance(loaded, dict):
            return None
        if loaded.get("status") not in VALID_PACKET_STATUSES:
            return None
        raw_hid = loaded.get("handoff_id")
        raw_ws = loaded.get("workspace_id")
        if not isinstance(raw_hid, str) or not re.match(r"^hf-[0-9a-f]{6}$", raw_hid.lower()):
            return None
        if not is_valid_workspace_id(raw_ws):
            return None
        if expected_workspace_id is not None and raw_ws != expected_workspace_id:
            return None
        return _scrub_packet_record(loaded)

    def _read_packet_file(
        self,
        json_path: Path,
        *,
        expected_workspace_id: str | None = None,
    ) -> dict[str, Any] | None:
        try:
            verify_managed_subpath(self.data_dir, json_path)
            raw_text = json_path.read_text(encoding="utf-8")
        except (OSError, ValueError):
            return None
        return self._parse_validated_packet_text(
            raw_text, expected_workspace_id=expected_workspace_id
        )

    def _scan_packets_dir_with_details_unlocked(
        self, pkt_dir: Path
    ) -> tuple[list[dict[str, Any]], bool, list[str]]:
        """Enumerate a workspace packets/ dir via os.scandir preserving I/O errors and corrupt IDs."""
        try:
            verify_managed_subpath(self.data_dir, pkt_dir)
        except ValueError:
            return [], False, []
        packets: list[dict[str, Any]] = []
        corrupt_hids: list[str] = []
        complete = True
        try:
            with os.scandir(pkt_dir) as it:
                entries = sorted(
                    (e for e in it if e.name.startswith("hf-") and e.name.endswith(".json")),
                    key=lambda e: e.name,
                )
        except FileNotFoundError:
            return [], True, []
        except OSError:
            return [], False, []

        expected_ws = pkt_dir.parent.name if pkt_dir.name == "packets" else None
        for ent in entries:
            hid_stem = ent.name[:-5].lower()
            if ent.is_symlink():
                corrupt_hids.append(hid_stem)
                continue
            jf = pkt_dir / ent.name
            try:
                raw_text = jf.read_text(encoding="utf-8")
            except UnicodeDecodeError:
                corrupt_hids.append(hid_stem)
                continue
            except FileNotFoundError:
                continue
            except OSError:
                complete = False
                continue
            pkt = self._parse_validated_packet_text(
                raw_text, expected_workspace_id=expected_ws
            )
            if pkt is not None:
                packets.append(pkt)
            else:
                corrupt_hids.append(hid_stem)
        return packets, complete, corrupt_hids

    def _scan_packets_dir_with_status_unlocked(self, pkt_dir: Path) -> tuple[list[dict[str, Any]], bool]:
        pkts, complete, _ = self._scan_packets_dir_with_details_unlocked(pkt_dir)
        return pkts, complete

    def _scan_all_packets_with_details_unlocked(
        self,
    ) -> tuple[dict[str, dict[str, Any]], bool, dict[str, str]]:
        ws_root = self.data_dir / "workspaces"
        discovered: dict[str, dict[str, Any]] = {}
        corrupt_by_hid: dict[str, str] = {}
        try:
            verify_managed_subpath(self.data_dir, ws_root)
        except ValueError:
            return discovered, False, corrupt_by_hid
        complete = True
        try:
            with os.scandir(ws_root) as it:
                ws_names = sorted(e.name for e in it)
        except FileNotFoundError:
            return discovered, True, corrupt_by_hid
        except OSError:
            return discovered, False, corrupt_by_hid

        for ws_name in ws_names:
            if not is_valid_workspace_id(ws_name):
                continue
            ws_dir = ws_root / ws_name
            try:
                st = os.lstat(ws_dir)
            except FileNotFoundError:
                continue
            except OSError:
                complete = False
                continue
            if not os.path.isdir(ws_dir) or os.path.islink(ws_dir):
                continue
            _ = st
            pkts, sub_complete, sub_corrupt = self._scan_packets_dir_with_details_unlocked(
                ws_dir / "packets"
            )
            if not sub_complete:
                complete = False
            for pkt in pkts:
                discovered[str(pkt["handoff_id"]).lower()] = pkt
            for chid in sub_corrupt:
                corrupt_by_hid[chid] = ws_name
        return discovered, complete, corrupt_by_hid

    def _scan_all_packets_with_status_unlocked(self) -> tuple[dict[str, dict[str, Any]], bool]:
        discovered, complete, _ = self._scan_all_packets_with_details_unlocked()
        return discovered, complete

    def _scan_all_packets_unlocked(self) -> dict[str, dict[str, Any]]:
        discovered, _ = self._scan_all_packets_with_status_unlocked()
        return discovered

    def _read_existing_index_packets_best_effort(self) -> dict[str, dict[str, Any]]:
        if not self._index_path.is_file() or self._index_path.is_symlink():
            return {}
        try:
            parsed = json.loads(self._index_path.read_bytes().decode("utf-8"))
        except (OSError, ValueError):
            return {}
        pmap = parsed.get("packets") if isinstance(parsed, dict) else None
        if not isinstance(pmap, dict):
            return {}
        return {str(k).lower(): dict(v) for k, v in pmap.items() if isinstance(v, Mapping)}

    def _merge_corrupt_tombstones_unlocked(
        self,
        entries: dict[str, dict[str, Any]],
        prior_packets: Mapping[str, Mapping[str, Any]],
        corrupt_by_hid: Mapping[str, str],
    ) -> None:
        candidate_hids = set(corrupt_by_hid.keys()) | set(prior_packets.keys())
        for chid in sorted(candidate_hids):
            if chid in entries or not re.match(r"^hf-[0-9a-f]{6}$", chid):
                continue
            prior_entry = prior_packets.get(chid)
            if not prior_entry or prior_entry.get("status") not in VALID_PACKET_STATUSES:
                continue
            cws_id = corrupt_by_hid.get(chid) or str(prior_entry.get("workspace_id") or "")
            if not is_valid_workspace_id(cws_id):
                continue
            still_exists = chid in corrupt_by_hid
            if not still_exists and prior_entry.get("corrupt"):
                try:
                    still_exists = (self._packets_dir(cws_id) / f"{chid}.json.corrupt").is_file()
                except OSError:
                    still_exists = True
            if still_exists:
                preserved = dict(prior_entry)
                preserved["corrupt"] = True
                preserved["workspace_id"] = cws_id
                entries[chid] = preserved

    def _rebuild_index_unlocked(self) -> dict[str, Any]:
        ensure_secure_dir(self.data_dir)
        prior_packets = self._read_existing_index_packets_best_effort()
        all_packets, scan_complete, corrupt_by_hid = self._scan_all_packets_with_details_unlocked()
        entries = {hid: _index_entry_from_packet(pkt) for hid, pkt in sorted(all_packets.items())}
        self._merge_corrupt_tombstones_unlocked(entries, prior_packets, corrupt_by_hid)
        index_obj: dict[str, Any] = {
            "version": 1,
            "updated_at": self._monotonic_epoch(),
            "packets": entries,
        }
        if scan_complete:
            atomic_write_text(
                self._index_path,
                json.dumps(index_obj, ensure_ascii=False, indent=2, sort_keys=True) + "\n",
            )
            self._clear_index_dirty_unlocked()
        else:
            # Preserve dirty marker and flag in-memory snapshot incomplete so callers never publish it as clean
            index_obj["_incomplete"] = True
            self._mark_index_dirty_unlocked()
        return index_obj

    def _load_or_rebuild_index_unlocked(self) -> dict[str, Any]:
        if self._index_dirty_path.exists():
            return self._rebuild_index_unlocked()
        if self._index_path.is_file():
            try:
                parsed = json.loads(self._index_path.read_bytes().decode("utf-8"))
                if isinstance(parsed, dict) and isinstance(parsed.get("packets"), dict):
                    return parsed
            except (OSError, ValueError):
                pass
        return self._rebuild_index_unlocked()

    def _write_index_unlocked(self, index_obj: Mapping[str, Any]) -> None:
        ensure_secure_dir(self.data_dir)
        if index_obj.get("_incomplete"):
            prior_packets = {
                **self._read_existing_index_packets_best_effort(),
                **{
                    str(k).lower(): dict(v)
                    for k, v in (index_obj.get("packets") or {}).items()
                    if isinstance(v, Mapping)
                },
            }
            all_packets, scan_complete, corrupt_by_hid = (
                self._scan_all_packets_with_details_unlocked()
            )
            if not scan_complete:
                self._mark_index_dirty_unlocked()
                return
            packets_dict = {hid: _index_entry_from_packet(pkt) for hid, pkt in sorted(all_packets.items())}
            self._merge_corrupt_tombstones_unlocked(packets_dict, prior_packets, corrupt_by_hid)
        else:
            packets_dict = dict(index_obj.get("packets") or {})
        payload = {
            "version": 1,
            "updated_at": self._monotonic_epoch(),
            "packets": packets_dict,
        }
        atomic_write_text(
            self._index_path,
            json.dumps(payload, ensure_ascii=False, indent=2, sort_keys=True) + "\n",
        )
        self._clear_index_dirty_unlocked()

    def _allocate_handoff_id_unlocked(
        self,
        index_obj: Mapping[str, Any],
        workspace_id: str,
    ) -> str:
        existing = index_obj.get("packets")
        known = set(existing.keys()) if isinstance(existing, Mapping) else set()
        pkt_dir = self._packets_dir(workspace_id)
        incomplete = bool(index_obj.get("_incomplete"))
        for _ in range(128):
            cand = f"hf-{os.urandom(3).hex()}"
            if cand in known or (pkt_dir / f"{cand}.json").exists():
                continue
            if incomplete and any(self.data_dir.glob(f"workspaces/*/packets/{cand}.json")):
                continue
            return cand
        raise RuntimeError("Unable to allocate collision-free handoff ID")

    def _write_workspace_meta_unlocked(
        self,
        ws: WorkspaceIdentity,
        git_facts: Mapping[str, Any],
        now: float,
    ) -> None:
        ws_dir = ensure_private_subdir(self._workspace_dir(ws.workspace_id), root_dir=self.data_dir)
        meta = {
            "workspace_id": ws.workspace_id,
            "canonical_root": ws.canonical_root,
            "git_common_dir": git_facts.get("git_common_dir"),
            "superproject_root": git_facts.get("superproject_root"),
            "updated_at": now,
        }
        atomic_write_text(
            ws_dir / "workspace.json",
            json.dumps(meta, ensure_ascii=False, indent=2, sort_keys=True) + "\n",
        )

    def _persist_packet_unlocked(
        self,
        packet: Mapping[str, Any],
        index_obj: dict[str, Any],
    ) -> dict[str, Any]:
        """Enforce strict write invariant: ① .md -> ② .json -> ③ index.json."""
        ensure_secure_dir(self.data_dir)
        scrubbed = _scrub_packet_record(packet)
        validated = validate_packet_record(scrubbed)
        ws_id = str(validated["workspace_id"])
        hid = str(validated["handoff_id"]).lower()
        pkt_dir = ensure_private_subdir(self._packets_dir(ws_id), root_dir=self.data_dir)

        md_path = pkt_dir / f"{hid}.md"
        json_path = pkt_dir / f"{hid}.json"

        md_content = render_packet_markdown(validated)
        # ① Pre-rendered Markdown first
        atomic_write_text(md_path, md_content)
        # Mark uncommitted index transaction before mutating authoritative JSON
        self._mark_index_dirty_unlocked()
        # ② Authoritative JSON state second
        atomic_write_text(
            json_path,
            json.dumps(validated, ensure_ascii=False, indent=2, sort_keys=True) + "\n",
        )
        # ③ Global index third (clears .index_dirty upon success)
        packets_map = index_obj.setdefault("packets", {})
        packets_map[hid] = _index_entry_from_packet(validated)
        self._write_index_unlocked(index_obj)
        return validated

    def _load_or_heal_markdown_unlocked(self, packet: Mapping[str, Any]) -> str:
        ws_id = str(packet["workspace_id"])
        hid = str(packet["handoff_id"]).lower()
        md_path = self._packets_dir(ws_id) / f"{hid}.md"
        rendered = render_packet_markdown(packet)
        existing_text: str | None = None
        if md_path.is_file():
            try:
                existing_text = md_path.read_text(encoding="utf-8")
            except (OSError, ValueError):
                existing_text = None
        if existing_text != rendered:
            ensure_private_subdir(md_path.parent, root_dir=self.data_dir)
            atomic_write_text(md_path, rendered)
        return rendered

    def _load_workspace_packets_with_details_unlocked(
        self, workspace_id: str
    ) -> tuple[list[dict[str, Any]], bool, list[str]]:
        pkt_dir = self._packets_dir(workspace_id)
        packets, complete, corrupt_hids = self._scan_packets_dir_with_details_unlocked(pkt_dir)
        packets.sort(key=lambda p: float(p.get("created_at") or 0.0), reverse=True)
        return packets, complete, corrupt_hids

    def _load_workspace_packets_with_status_unlocked(
        self, workspace_id: str
    ) -> tuple[list[dict[str, Any]], bool]:
        packets, complete, _ = self._load_workspace_packets_with_details_unlocked(workspace_id)
        return packets, complete

    def _find_corrupt_active_hids_unlocked(
        self,
        workspace_id: str,
        corrupt_hids: list[str],
        index_obj: Mapping[str, Any],
        live_git: Mapping[str, Any] | None = None,
    ) -> list[str]:
        if not corrupt_hids:
            return []
        pmap = index_obj.get("packets")
        idx_packets = pmap if isinstance(pmap, Mapping) else {}
        is_valid_git = bool(
            live_git
            and live_git.get("is_git_repo")
            and live_git.get("git_probe_status") != "probe_error"
        )
        cur_safe_branch = (
            redact_secrets(str(live_git.get("branch") or ""))
            if (is_valid_git and live_git is not None)
            else ""
        )
        flagged: list[str] = []
        for chid in corrupt_hids:
            entry = idx_packets.get(chid)
            if isinstance(entry, Mapping):
                if entry.get("workspace_id") and str(entry.get("workspace_id")) != workspace_id:
                    continue
                if entry.get("status") not in ("pending", "leased"):
                    continue
                idx_branch = entry.get("branch")
                if (
                    is_valid_git
                    and isinstance(idx_branch, str)
                    and idx_branch
                    and cur_safe_branch
                    and "[REDACTED]" not in idx_branch
                    and idx_branch != cur_safe_branch
                ):
                    continue
                flagged.append(chid)
            else:
                flagged.append(chid)
        return flagged

    def _load_workspace_packets_unlocked(self, workspace_id: str) -> list[dict[str, Any]]:
        packets, _ = self._load_workspace_packets_with_status_unlocked(workspace_id)
        return packets

    @staticmethod
    def _reconcile_ws_with_git(
        ws: WorkspaceIdentity,
        git_facts: Mapping[str, Any],
    ) -> WorkspaceIdentity:
        raw_toplevel = git_facts.get("toplevel")
        if (
            git_facts.get("is_git_repo")
            and git_facts.get("git_probe_status") != "probe_error"
            and isinstance(raw_toplevel, str)
            and raw_toplevel
            and raw_toplevel != ws.canonical_root
        ):
            return resolve_workspace_identity(raw_toplevel)
        return ws

    def _build_hard_facts(
        self,
        cwd: str | Path,
        ws: WorkspaceIdentity,
        *,
        session_id: str | None,
        transcript_path: str | Path | None,
        now: float,
    ) -> tuple[dict[str, Any], Any, WorkspaceIdentity]:
        binding = resolve_session_binding(
            cwd,
            explicit_session_id=session_id,
            explicit_transcript_path=transcript_path,
            env=self._env,
        )
        git_facts = collect_git_facts(cwd)
        reconciled_ws = self._reconcile_ws_with_git(ws, git_facts)
        verified_root = reconciled_ws.canonical_root
        t_anchor = extract_transcript_anchor(binding.transcript_path)
        hard_facts: dict[str, Any] = {
            "cwd": str(Path(cwd).expanduser()),
            "canonical_root": verified_root,
            "source_session_id": binding.session_id,
            "session_id_source": binding.session_id_source,
            "created_at": now,
            "updated_at": now,
            "git": git_facts,
            "transcript_anchor": t_anchor,
        }
        return hard_facts, binding, reconciled_ws

    def _find_packet_anywhere_unlocked(
        self,
        handoff_id: str,
        index_obj: dict[str, Any],
    ) -> tuple[dict[str, Any], dict[str, Any]] | None:
        hid = handoff_id.strip().lower()
        packets_map = index_obj.get("packets")
        if isinstance(packets_map, Mapping) and isinstance(packets_map.get(hid), Mapping):
            ws_id = str(packets_map[hid].get("workspace_id") or "")
            if is_valid_workspace_id(ws_id):
                cand_path = self._packets_dir(ws_id) / f"{hid}.json"
                pkt = self._read_packet_file(cand_path, expected_workspace_id=ws_id)
                if pkt is not None:
                    return pkt, index_obj

        # Self-heal rebuild if missing or stale in index.json
        rebuilt = self._rebuild_index_unlocked()
        rmap = rebuilt.get("packets")
        if isinstance(rmap, Mapping) and isinstance(rmap.get(hid), Mapping):
            ws_id = str(rmap[hid].get("workspace_id") or "")
            if is_valid_workspace_id(ws_id):
                pkt = self._read_packet_file(
                    self._packets_dir(ws_id) / f"{hid}.json", expected_workspace_id=ws_id
                )
                if pkt is not None:
                    return pkt, rebuilt
        return None

    def _find_packet_readonly_unlocked(self, handoff_id: str) -> dict[str, Any] | None:
        """Pure read-only packet lookup without acquiring locks or writing index/lock files."""
        if not self.data_dir.is_dir():
            return None
        hid = handoff_id.strip().lower()
        if self._index_path.is_file():
            try:
                idx = json.loads(self._index_path.read_text(encoding="utf-8"))
                pmap = idx.get("packets") if isinstance(idx, Mapping) else None
                if isinstance(pmap, Mapping) and isinstance(pmap.get(hid), Mapping):
                    ws_id = str(pmap[hid].get("workspace_id") or "")
                    if is_valid_workspace_id(ws_id):
                        pkt = self._read_packet_file(
                            self._packets_dir(ws_id) / f"{hid}.json",
                            expected_workspace_id=ws_id,
                        )
                        if pkt is not None:
                            return pkt
            except (OSError, ValueError):
                pass
        return self._scan_all_packets_unlocked().get(hid)

    def create_draft(
        self,
        cwd: str | Path,
        *,
        session_id: str | None = None,
        transcript_path: str | Path | None = None,
        from_backup_id: str | None = None,
        preview_only: bool = False,
        allow_cross_workspace: bool = False,
    ) -> dict[str, Any]:
        ws = resolve_workspace_identity(cwd)
        now = self._monotonic_epoch()
        hard_facts, _, ws = self._build_hard_facts(
            cwd,
            ws,
            session_id=session_id,
            transcript_path=transcript_path,
            now=now,
        )

        cloned_backup_ctx: dict[str, Any] | None = None
        cloned_from_id: str | None = None
        if from_backup_id:
            if preview_only:
                src_pkt = self._find_packet_readonly_unlocked(from_backup_id)
                if src_pkt is None:
                    raise KeyError(f"Backup packet not found: {from_backup_id}")
                self._check_workspace_compatibility(
                    ws,
                    hard_facts["git"],
                    src_pkt,
                    allow_cross_workspace=allow_cross_workspace,
                )
                if src_pkt.get("status") != "backup":
                    raise ValueError(
                        f"Packet {src_pkt['handoff_id']} has status '{src_pkt.get('status')}' (expected 'backup')"
                    )
                cloned_from_id = str(src_pkt["handoff_id"])
                if isinstance(src_pkt.get("backup_context"), Mapping):
                    cloned_backup_ctx = dict(src_pkt["backup_context"])
            else:
                ensure_secure_dir(self.data_dir, workspace_roots=[ws.canonical_root])
                with acquire_hierarchy(
                    self.data_dir,
                    [ws.workspace_id],
                    include_global=True,
                    timeout_ms=self.lock_timeout_ms,
                ):
                    index_obj = self._load_or_rebuild_index_unlocked()
                    found = self._find_packet_anywhere_unlocked(from_backup_id, index_obj)
                    if found is None:
                        raise KeyError(f"Backup packet not found: {from_backup_id}")
                    src_pkt, _ = found
                    self._check_workspace_compatibility(
                        ws,
                        hard_facts["git"],
                        src_pkt,
                        allow_cross_workspace=allow_cross_workspace,
                    )
                    if src_pkt.get("status") != "backup":
                        raise ValueError(
                            f"Packet {src_pkt['handoff_id']} has status '{src_pkt.get('status')}' (expected 'backup')"
                        )
                    cloned_from_id = str(src_pkt["handoff_id"])
                    if isinstance(src_pkt.get("backup_context"), Mapping):
                        cloned_backup_ctx = dict(src_pkt["backup_context"])

        if preview_only:
            preview: dict[str, Any] = {
                "handoff_id": None,
                "status": "preview",
                "workspace_id": ws.workspace_id,
                "created_at": now,
                "updated_at": now,
                "hard_facts": hard_facts,
                "cognition": None,
                "notified_branches": [],
            }
            if cloned_from_id:
                preview["cloned_from_backup_id"] = cloned_from_id
                preview["backup_context"] = cloned_backup_ctx
            return _scrub_packet_record(preview)

        ensure_secure_dir(self.data_dir, workspace_roots=[ws.canonical_root])
        with acquire_hierarchy(
            self.data_dir,
            [ws.workspace_id],
            include_global=True,
            timeout_ms=self.lock_timeout_ms,
        ):
            index_obj = self._load_or_rebuild_index_unlocked()
            hid = self._allocate_handoff_id_unlocked(index_obj, ws.workspace_id)
            self._write_workspace_meta_unlocked(ws, hard_facts["git"], now)
            record: dict[str, Any] = {
                "handoff_id": hid,
                "status": "draft",
                "workspace_id": ws.workspace_id,
                "created_at": now,
                "updated_at": now,
                "hard_facts": hard_facts,
                "cognition": None,
                "notified_branches": [],
            }
            if cloned_from_id:
                record["cloned_from_backup_id"] = cloned_from_id
                record["backup_context"] = cloned_backup_ctx
            saved = self._persist_packet_unlocked(record, index_obj)
            self._gc_workspace_unlocked(ws.workspace_id, index_obj, dry_run=False)
            return saved

    def commit_packet(
        self,
        cwd: str | Path,
        *,
        cognition: Mapping[str, Any] | None,
        draft_id: str | None = None,
        from_backup_id: str | None = None,
        session_id: str | None = None,
        transcript_path: str | Path | None = None,
        supersede: bool = False,
        allow_branch_drift: bool = False,
        allow_cross_workspace: bool = False,
    ) -> dict[str, Any]:
        ws = resolve_workspace_identity(cwd)
        now = self._monotonic_epoch()
        live_hard_facts, _, ws = self._build_hard_facts(
            cwd,
            ws,
            session_id=session_id,
            transcript_path=transcript_path,
            now=now,
        )

        validated_cognition = (
            validate_and_normalize_cognition(cognition) if cognition is not None else None
        )

        ensure_secure_dir(self.data_dir, workspace_roots=[ws.canonical_root])
        target_ws_ids = [ws.workspace_id]
        if draft_id is None and from_backup_id:
            with acquire_hierarchy(
                self.data_dir,
                [ws.workspace_id],
                include_global=True,
                timeout_ms=self.lock_timeout_ms,
            ):
                pre_idx = self._load_or_rebuild_index_unlocked()
                pre_found = self._find_packet_anywhere_unlocked(from_backup_id, pre_idx)
                if pre_found is None:
                    raise KeyError(f"Backup packet not found: {from_backup_id}")
                pre_bk, _ = pre_found
                target_ws_ids = sorted({ws.workspace_id, str(pre_bk["workspace_id"])})

        with acquire_hierarchy(
            self.data_dir,
            target_ws_ids,
            include_global=True,
            timeout_ms=self.lock_timeout_ms,
        ):
            index_obj = self._load_or_rebuild_index_unlocked()
            self._write_workspace_meta_unlocked(ws, live_hard_facts["git"], now)

            if draft_id is not None:
                hid = draft_id.strip().lower()
                existing_path = self._packets_dir(ws.workspace_id) / f"{hid}.json"
                existing = self._read_packet_file(existing_path)
                if existing is None:
                    raise KeyError(f"Packet not found in current workspace: {hid}")

                # Idempotent --supersede on an already-pending/leased packet without re-sending cognition
                if validated_cognition is None:
                    if existing["status"] not in ("pending", "leased"):
                        raise ValueError(
                            f"cognition payload is required unless superseding from an active pending/leased packet "
                            f"(got status '{existing['status']}')"
                        )
                    target_pkt = existing
                else:
                    if existing["status"] != "draft":
                        raise ValueError(
                            f"Packet {hid} has status '{existing['status']}'; "
                            "only 'draft' packets can be committed with cognition in-place."
                        )
                    orig_git = existing.get("hard_facts", {}).get("git", {})
                    live_git = live_hard_facts["git"]
                    if (
                        not allow_branch_drift
                        and orig_git.get("is_git_repo")
                        and not _same_git_branch(orig_git, live_git)
                    ):
                        raise BranchDriftError(
                            f"Branch changed since draft creation: "
                            f"{orig_git.get('branch')!r} -> {live_git.get('branch')!r}"
                        )
                    merged_hf = dict(live_hard_facts)
                    if not merged_hf.get("source_session_id") and existing.get("hard_facts", {}).get(
                        "source_session_id"
                    ):
                        merged_hf["source_session_id"] = existing["hard_facts"]["source_session_id"]
                        merged_hf["session_id_source"] = existing["hard_facts"].get(
                            "session_id_source", "none"
                        )
                    merged_hf["created_at"] = existing.get("created_at", now)
                    target_pkt = {
                        **existing,
                        "handoff_id": hid,
                        "status": "pending",
                        "updated_at": now,
                        "hard_facts": merged_hf,
                        "cognition": validated_cognition,
                        "notified_branches": list(existing.get("notified_branches") or []),
                    }
                    target_pkt = self._persist_packet_unlocked(target_pkt, index_obj)
            else:
                if validated_cognition is None:
                    raise ValueError("cognition payload is required when creating a packet")
                cloned_from_id: str | None = None
                cloned_backup_ctx: dict[str, Any] | None = None
                if from_backup_id:
                    found_bk = self._find_packet_anywhere_unlocked(from_backup_id, index_obj)
                    if found_bk is None:
                        raise KeyError(f"Backup packet not found: {from_backup_id}")
                    src_bk, index_obj = found_bk
                    self._check_workspace_compatibility(
                        ws,
                        live_hard_facts["git"],
                        src_bk,
                        allow_cross_workspace=allow_cross_workspace,
                    )
                    if src_bk.get("status") != "backup":
                        raise ValueError(
                            f"Packet {src_bk['handoff_id']} has status '{src_bk.get('status')}' (expected 'backup')"
                        )
                    cloned_from_id = str(src_bk["handoff_id"])
                    if isinstance(src_bk.get("backup_context"), Mapping):
                        cloned_backup_ctx = dict(src_bk["backup_context"])
                hid = self._allocate_handoff_id_unlocked(index_obj, ws.workspace_id)
                target_pkt = {
                    "handoff_id": hid,
                    "status": "pending",
                    "workspace_id": ws.workspace_id,
                    "created_at": now,
                    "updated_at": now,
                    "hard_facts": live_hard_facts,
                    "cognition": validated_cognition,
                    "notified_branches": [],
                }
                if cloned_from_id:
                    target_pkt["cloned_from_backup_id"] = cloned_from_id
                    if cloned_backup_ctx is not None:
                        target_pkt["backup_context"] = cloned_backup_ctx
                target_pkt = self._persist_packet_unlocked(target_pkt, index_obj)

            # Evaluate same-session auto-supersede and same-branch conflicts
            target_hf = target_pkt["hard_facts"]
            target_sid = target_hf.get("source_session_id")
            target_sid_src = target_hf.get("session_id_source")
            target_git = target_hf.get("git") or {}
            target_is_git = bool(target_git.get("is_git_repo"))
            target_probe_err = target_git.get("git_probe_status") == "probe_error"

            superseded_ids: list[str] = []
            conflicting_pending: list[dict[str, Any]] = []
            ws_packets, ws_scan_complete, ws_corrupt = (
                self._load_workspace_packets_with_details_unlocked(ws.workspace_id)
            )
            corrupt_active_ids = self._find_corrupt_active_hids_unlocked(
                ws.workspace_id, ws_corrupt, index_obj, target_git
            )

            for other in ws_packets:
                ohid = str(other["handoff_id"]).lower()
                if ohid == target_pkt["handoff_id"]:
                    continue
                if other.get("status") not in ("pending", "leased"):
                    continue

                ohf = other.get("hard_facts") or {}
                ogit = ohf.get("git") or {}
                other_probe_err = ogit.get("git_probe_status") == "probe_error"
                other_is_git = bool(ogit.get("is_git_repo"))

                if target_probe_err or other_probe_err or (target_is_git != other_is_git):
                    same_exact_session = False
                    same_branch = False
                else:
                    same_exact_session = (
                        bool(target_sid)
                        and target_sid_src in ("env", "arg")
                        and ohf.get("source_session_id") == target_sid
                        and ohf.get("session_id_source") in ("env", "arg")
                    )
                    same_branch = _same_git_branch(target_git, ogit) if target_is_git else True

                if same_exact_session or (supersede and same_branch):
                    updated_other = {
                        **other,
                        "status": "superseded",
                        "superseded_by": target_pkt["handoff_id"],
                        "updated_at": self._monotonic_epoch(),
                    }
                    self._persist_packet_unlocked(updated_other, index_obj)
                    superseded_ids.append(ohid)
                elif same_branch:
                    conflicting_pending.append(_index_entry_from_packet(other))

            if ws_scan_complete:
                self._gc_workspace_unlocked(ws.workspace_id, index_obj, dry_run=False)
            return {
                "packet": target_pkt,
                "workspace_scan_complete": ws_scan_complete,
                "corrupt_active_ids": corrupt_active_ids,
                "auto_inject_ready": (
                    ws_scan_complete
                    and (not corrupt_active_ids)
                    and (not target_probe_err)
                    and (len(conflicting_pending) == 0)
                ),
                "conflicting_pending": conflicting_pending,
                "superseded_ids": superseded_ids,
            }

    def create_backup(
        self,
        cwd: str | Path,
        *,
        session_id: str,
        transcript_path: Path | None,
        byte_offset: int,
    ) -> tuple[dict[str, Any], bool]:
        ws = resolve_workspace_identity(cwd)
        now = self._monotonic_epoch()
        git_facts = collect_git_facts(cwd)
        ws = self._reconcile_ws_with_git(ws, git_facts)
        t_anchor, raw_backup_ctx = extract_anchor_and_backup_context(transcript_path)
        backup_ctx = validate_backup_context(raw_backup_ctx)

        ensure_secure_dir(self.data_dir, workspace_roots=[ws.canonical_root])
        with acquire_hierarchy(
            self.data_dir,
            [ws.workspace_id],
            include_global=True,
            timeout_ms=self.lock_timeout_ms,
        ):
            index_obj = self._load_or_rebuild_index_unlocked()
            for existing in self._load_workspace_packets_unlocked(ws.workspace_id):
                if existing.get("status") != "backup":
                    continue
                ehf = existing.get("hard_facts") or {}
                created = float(existing.get("created_at") or 0.0)
                if (
                    ehf.get("source_session_id") == session_id
                    and existing.get("backup_byte_offset") == byte_offset
                    and abs(now - created) <= _BACKUP_DEDUP_WINDOW_SECONDS
                ):
                    return existing, False

            self._write_workspace_meta_unlocked(ws, git_facts, now)
            hid = self._allocate_handoff_id_unlocked(index_obj, ws.workspace_id)
            record: dict[str, Any] = {
                "handoff_id": hid,
                "status": "backup",
                "workspace_id": ws.workspace_id,
                "created_at": now,
                "updated_at": now,
                "backup_byte_offset": int(byte_offset),
                "hard_facts": {
                    "cwd": str(Path(cwd).expanduser()),
                    "canonical_root": (
                        str(git_facts["toplevel"])
                        if (
                            git_facts.get("is_git_repo")
                            and git_facts.get("git_probe_status") != "probe_error"
                            and git_facts.get("toplevel")
                        )
                        else ws.canonical_root
                    ),
                    "source_session_id": session_id,
                    "session_id_source": "arg",
                    "created_at": now,
                    "updated_at": now,
                    "git": git_facts,
                    "transcript_anchor": t_anchor,
                },
                "cognition": None,
                "backup_context": backup_ctx,
                "notified_branches": [],
            }
            saved = self._persist_packet_unlocked(record, index_obj)
            self._gc_workspace_unlocked(ws.workspace_id, index_obj, dry_run=False)
            return saved, True

    def _is_zero_turn_empty_lease(self, cwd: str | Path, leased_by_session: str | None) -> bool:
        if not leased_by_session:
            return True
        mon = self.read_monitor(leased_by_session)
        if int(mon.get("turn_count", 0) or 0) > 0:
            return False
        start_offset = max(0, int(mon.get("baseline_byte_offset", 0) or 0))
        rec_tname = mon.get("transcript_name")
        binding = resolve_session_binding(
            cwd,
            explicit_session_id=leased_by_session,
            env=self._env,
        )
        if binding.transcript_path is not None and binding.transcript_path.is_file():
            if isinstance(rec_tname, str) and rec_tname and binding.transcript_path.name != rec_tname:
                start_offset = 0
            if has_user_message_since(binding.transcript_path, start_offset=start_offset):
                return False
        return True

    def release_unconfirmed_session_leases(self, session_id: str) -> list[str]:
        """Revert any unconfirmed `leased` packets owned by `session_id` back to `pending` (e.g. on `/clear`)."""
        if not session_id or not session_id.strip() or not self.data_dir.is_dir():
            return []
        mon = self.read_monitor(session_id)
        cand_pairs: list[tuple[str, str]] = []
        m_hid = mon.get("leased_packet_id")
        m_ws = mon.get("leased_workspace_id")
        if (
            isinstance(m_hid, str)
            and re.match(r"^hf-[0-9a-f]{6}$", m_hid.lower())
            and is_valid_workspace_id(m_ws)
        ):
            cand_pairs.append((str(m_ws), m_hid.lower()))

        if self._index_path.is_file():
            try:
                idx = json.loads(self._index_path.read_text(encoding="utf-8"))
                pmap = idx.get("packets") if isinstance(idx, Mapping) else None
                if isinstance(pmap, Mapping):
                    for hid, entry in pmap.items():
                        c_hid = str(hid).lower()
                        c_ws = str(entry.get("workspace_id") or "") if isinstance(entry, Mapping) else ""
                        if (
                            isinstance(entry, Mapping)
                            and entry.get("status") == "leased"
                            and entry.get("leased_by_session") == session_id
                            and re.match(r"^hf-[0-9a-f]{6}$", c_hid)
                            and is_valid_workspace_id(c_ws)
                            and (c_ws, c_hid) not in cand_pairs
                        ):
                            cand_pairs.append((c_ws, c_hid))
            except (OSError, ValueError):
                pass

        reverted_ids: list[str] = []
        if cand_pairs or self._index_dirty_path.exists():
            ensure_secure_dir(self.data_dir)
            ws_ids = sorted({ws_id for ws_id, _ in cand_pairs})
            with acquire_hierarchy(
                self.data_dir,
                ws_ids,
                include_global=True,
                timeout_ms=self.lock_timeout_ms,
            ):
                index_obj = self._load_or_rebuild_index_unlocked()
                pmap = index_obj.get("packets")
                if isinstance(pmap, Mapping):
                    for hid, entry in list(pmap.items()):
                        c_hid = str(hid).lower()
                        c_ws = str(entry.get("workspace_id") or "") if isinstance(entry, Mapping) else ""
                        if (
                            isinstance(entry, Mapping)
                            and entry.get("status") == "leased"
                            and entry.get("leased_by_session") == session_id
                            and re.match(r"^hf-[0-9a-f]{6}$", c_hid)
                            and is_valid_workspace_id(c_ws)
                            and (c_ws, c_hid) not in cand_pairs
                        ):
                            cand_pairs.append((c_ws, c_hid))
            if sorted({ws_id for ws_id, _ in cand_pairs}) != ws_ids:
                ws_ids = sorted({ws_id for ws_id, _ in cand_pairs})
            if ws_ids:
                with acquire_hierarchy(
                    self.data_dir,
                    ws_ids,
                    include_global=True,
                    timeout_ms=self.lock_timeout_ms,
                ):
                    index_obj = self._load_or_rebuild_index_unlocked()
                    for ws_id, hid in cand_pairs:
                        pkt_path = self._packets_dir(ws_id) / f"{hid}.json"
                        pkt = self._read_packet_file(pkt_path, expected_workspace_id=ws_id)
                        if (
                            pkt is not None
                            and pkt.get("status") == "leased"
                            and pkt.get("leased_by_session") == session_id
                        ):
                            reverted = dict(pkt)
                            reverted["status"] = "pending"
                            reverted["leased_by_session"] = None
                            reverted["leased_at"] = None
                            reverted.pop("lease_flushed", None)
                            reverted["updated_at"] = self._monotonic_epoch()
                            self._persist_packet_unlocked(reverted, index_obj)
                            reverted_ids.append(hid)

        try:
            self.update_monitor(
                session_id,
                lambda m: {
                    **m,
                    "leased_packet_id": None,
                    "leased_workspace_id": None,
                },
            )
        except (LockTimeoutError, OSError, ValueError):
            pass
        return reverted_ids

    def _has_other_workspace_candidates_unlocked(
        self,
        current_ws_id: str,
        *,
        active_only: bool,
    ) -> bool:
        if active_only:
            if self._index_dirty_path.exists():
                return True
            pmap = self._read_existing_index_packets_best_effort()
            for entry in pmap.values():
                if (
                    entry.get("status") in ("pending", "leased")
                    and entry.get("workspace_id") != current_ws_id
                ):
                    return True
            return False
        ws_root = self.data_dir / "workspaces"
        if not ws_root.is_dir() or ws_root.is_symlink():
            return False
        try:
            with os.scandir(ws_root) as it:
                return any(
                    e.name != current_ws_id and not e.is_symlink() and e.is_dir()
                    for e in it
                )
        except OSError:
            return False

    def lease_for_session_start(
        self,
        cwd: str | Path,
        *,
        session_id: str,
        allow_same_session: bool = False,
        defer_confirmable: bool = False,
    ) -> dict[str, Any]:
        ws = resolve_workspace_identity(cwd)
        if not ws.exists:
            return {"action": "none", "packet": None, "markdown": "", "drift_files": []}

        has_other_active = self._has_other_workspace_candidates_unlocked(
            ws.workspace_id, active_only=True
        )
        ws_pkt_dir_exists = self._packets_dir(ws.workspace_id).is_dir()
        if not self._index_dirty_path.exists() and not ws_pkt_dir_exists and not has_other_active:
            return {"action": "none", "packet": None, "markdown": "", "drift_files": []}

        if ws_pkt_dir_exists:
            pre_pkts, pre_complete, pre_corrupt = self._load_workspace_packets_with_details_unlocked(
                ws.workspace_id
            )
            pre_active = [
                p
                for p in pre_pkts
                if p.get("status") in ("pending", "leased")
            ]
            if (
                pre_complete
                and not pre_corrupt
                and not pre_active
                and not self._index_dirty_path.exists()
                and not has_other_active
            ):
                return {"action": "none", "packet": None, "markdown": "", "drift_files": []}

        # Probe Git outside the global lock so slow Git I/O never stalls other sessions
        live_git = collect_git_facts(cwd)
        ws = self._reconcile_ws_with_git(ws, live_git)
        live_probe = str(live_git.get("git_probe_status") or "non_repo")
        is_git = bool(live_git.get("is_git_repo"))
        current_branch = live_git.get("branch") if is_git else None

        leased_result: dict[str, Any] | None = None
        ensure_secure_dir(self.data_dir, workspace_roots=[ws.canonical_root])
        with acquire_hierarchy(
            self.data_dir,
            [ws.workspace_id],
            include_global=True,
            timeout_ms=self.lock_timeout_ms,
        ):
            index_obj = self._load_or_rebuild_index_unlocked()
            all_ws, ws_complete, ws_corrupt = self._load_workspace_packets_with_details_unlocked(
                ws.workspace_id
            )
            if not ws_complete:
                return {
                    "action": "notice",
                    "reason": "incomplete_packet_scan",
                    "packet": None,
                    "markdown": (
                        "检测到当前工作区存在暂时不可读的交接包文件，为避免遗漏冲突候选已暂停自动注入；"
                        "请检查插件数据目录权限（或运行 `codex-handoff doctor --fix-permissions`）后重试。"
                    ),
                    "drift_files": [],
                }
            corrupt_active = self._find_corrupt_active_hids_unlocked(
                ws.workspace_id, ws_corrupt, index_obj, live_git
            )
            if corrupt_active:
                bad_list = ", ".join(corrupt_active[:5])
                return {
                    "action": "notice",
                    "reason": "corrupt_active_packet",
                    "packet": None,
                    "markdown": (
                        f"检测到当前工作区存在无法解析的活跃交接包（{bad_list}），"
                        "为避免遗漏冲突候选已暂停自动注入；请指定具体包 ID 恢复（如 `接力 <id>`）。"
                    ),
                    "drift_files": [],
                }
            active = [p for p in all_ws if p.get("status") in ("pending", "leased")]
            if not allow_same_session and session_id:
                active = [
                    p
                    for p in active
                    if not (
                        p.get("hard_facts", {}).get("source_session_id") == session_id
                        and p.get("hard_facts", {}).get("session_id_source") in ("env", "arg")
                    )
                ]
            if not active:
                return {"action": "none", "packet": None, "markdown": "", "drift_files": []}

            if live_probe == "probe_error":
                first_pkt = active[0]
                hid = str(first_pkt["handoff_id"])
                msg = (
                    f"检测到待接力交接包 {hid}，但当前目录 Git 状态探测异常，已暂停自动注入；"
                    f"确认恢复请输入：接力 {hid}"
                )
                return {
                    "action": "notice",
                    "reason": "git_probe_error",
                    "packet": first_pkt,
                    "markdown": msg,
                    "drift_files": [],
                }

            probe_err_active = [
                p
                for p in active
                if (p.get("hard_facts", {}).get("git") or {}).get("git_probe_status") == "probe_error"
            ]
            healthy_active = [
                p
                for p in active
                if (p.get("hard_facts", {}).get("git") or {}).get("git_probe_status") != "probe_error"
            ]
            git_active = [
                p
                for p in healthy_active
                if bool((p.get("hard_facts", {}).get("git") or {}).get("is_git_repo"))
            ]
            nongit_active = [
                p
                for p in healthy_active
                if not bool((p.get("hard_facts", {}).get("git") or {}).get("is_git_repo"))
            ]

            if not healthy_active and probe_err_active:
                err_pkt = probe_err_active[0]
                hid = str(err_pkt["handoff_id"])
                msg = (
                    f"检测到打包期间 Git 元数据探测异常的交接包 {hid}，已暂停自动注入；"
                    f"确认需要恢复请输入：接力 {hid}"
                )
                return {
                    "action": "notice",
                    "reason": "saved_git_probe_error",
                    "packet": err_pkt,
                    "markdown": msg,
                    "drift_files": [],
                }

            if is_git:
                branch_candidates = [
                    p
                    for p in git_active
                    if _same_git_branch(live_git, (p.get("hard_facts", {}).get("git") or {}))
                ]
            else:
                if git_active and not nongit_active:
                    first_git_pkt = git_active[0]
                    hid = str(first_git_pkt["handoff_id"])
                    msg = (
                        f"检测到原 Git 仓库交接包 {hid}，但当前目录缺失 `.git` 元数据，已暂停自动注入；"
                        f"确认需要按普通目录恢复请输入：接力 {hid}"
                    )
                    return {
                        "action": "notice",
                        "reason": "git_repo_missing",
                        "packet": first_git_pkt,
                        "markdown": msg,
                        "drift_files": [],
                    }
                branch_candidates = list(nongit_active)

            if len(branch_candidates) == 1:
                pkt = branch_candidates[0]
                hid = str(pkt["handoff_id"])
                p_status = pkt.get("status")
                leased_owner = pkt.get("leased_by_session")
                can_lease = p_status == "pending" or (
                    p_status == "leased"
                    and (
                        pkt.get("lease_flushed") is False
                        or leased_owner == session_id
                        or self._is_zero_turn_empty_lease(cwd, str(leased_owner or ""))
                    )
                )
                if not can_lease:
                    msg = (
                        f"交接包 {hid} 已在另一活跃会话载入；如需在此窗口接管请输入："
                        f"接力 {hid} --reclaim"
                    )
                    return {
                        "action": "notice",
                        "reason": "leased_by_active_session",
                        "packet": pkt,
                        "markdown": msg,
                        "drift_files": [],
                    }

                pgit = (pkt.get("hard_facts") or {}).get("git") or {}
                if is_git:
                    pgit_probe = pgit.get("git_probe_status")
                    live_head = live_git.get("head_commit")
                    pkt_head = pgit.get("head_commit")
                    if pgit_probe == "probe_error":
                        head_matches = False
                    elif live_head is None and pkt_head is None:
                        head_matches = (
                            live_probe == "unborn" and pgit_probe in ("unborn", None)
                        )
                    else:
                        head_matches = (live_head is not None and live_head == pkt_head)
                    seq_matches = live_git.get("sequencer_state") == pgit.get("sequencer_state")
                    if not (head_matches and seq_matches):
                        why = (
                            "HEAD commit 已变化"
                            if not head_matches
                            else f"Git 进行态已变为 {live_git.get('sequencer_state') or 'clean'}"
                        )
                        safe_title = sanitize_untrusted_meta(
                            _packet_title(pkt), max_chars=80, strip_backticks=True
                        )
                        msg = (
                            f"检测到当前分支待接力包 {hid}（{safe_title}），因{why}未自动注入；"
                            f"确认需要恢复请输入：接力 {hid}"
                        )
                        return {
                            "action": "notice",
                            "reason": "head_or_sequencer_mismatch",
                            "packet": pkt,
                            "markdown": msg,
                            "drift_files": [],
                        }

                now = self._monotonic_epoch()
                leased_pkt = {
                    **pkt,
                    "status": "leased",
                    "leased_by_session": session_id,
                    "leased_at": now,
                    "lease_flushed": not defer_confirmable,
                    "updated_at": now,
                }
                drift_files: list[str] = []
                if is_git and live_git.get("worktree_fingerprint") != pgit.get(
                    "worktree_fingerprint"
                ):
                    drift_files = compute_drift_files(pgit, live_git) or ["(工作树状态已变更)"]

                try:
                    raw_md = self._load_or_heal_markdown_unlocked(leased_pkt)
                    saved = self._persist_packet_unlocked(leased_pkt, index_obj)
                    injected_md = decorate_for_injection(
                        raw_md,
                        saved,
                        drift_files=drift_files,
                        now_epoch=now,
                    )
                except BaseException:
                    # Roll back authoritative JSON/MD to pre-lease state so an undelivered lease
                    # can NEVER be rebuilt into index.json as confirmably leased on subsequent prompt
                    try:
                        rb_pkt = validate_packet_record(_scrub_packet_record(pkt))
                        pkt_dir = self._packets_dir(ws.workspace_id)
                        rb_hid = str(rb_pkt["handoff_id"]).lower()
                        self._mark_index_dirty_unlocked()
                        atomic_write_text(pkt_dir / f"{rb_hid}.md", render_packet_markdown(rb_pkt))
                        atomic_write_text(
                            pkt_dir / f"{rb_hid}.json",
                            json.dumps(rb_pkt, ensure_ascii=False, indent=2, sort_keys=True) + "\n",
                        )
                        packets_map = index_obj.get("packets")
                        if isinstance(packets_map, dict):
                            packets_map[rb_hid] = _index_entry_from_packet(rb_pkt)
                    except OSError:
                        pass
                    raise

                leased_result = {
                    "action": "leased",
                    "packet": saved,
                    "prior_packet": pkt,
                    "markdown": injected_md,
                    "drift_files": drift_files,
                }
            elif len(branch_candidates) > 1:
                ids = ", ".join(str(p["handoff_id"]) for p in branch_candidates[:6])
                msg = (
                    f"当前分支存在 {len(branch_candidates)} 个未消费交接包（{ids}），"
                    "为避免误注入已暂停自动加载；请指定短口令如：接力 <id>"
                )
                return {
                    "action": "notice",
                    "reason": "multiple_candidates",
                    "packet": None,
                    "markdown": msg,
                    "drift_files": [],
                }
            else:
                # len(branch_candidates) == 0: check ambiguous legacy packets or other-branch pending packets
                ambiguous_git_active = [
                    p
                    for p in git_active
                    if _derive_git_branch_id((p.get("hard_facts", {}).get("git") or {})) is None
                ]
                if is_git and ambiguous_git_active and len(ambiguous_git_active) == len(git_active):
                    amb_pkt = ambiguous_git_active[0]
                    amb_hid = str(amb_pkt["handoff_id"])
                    msg = (
                        f"检测到分支身份信息不足的旧版交接包 {amb_hid}，为避免跨分支误载入已暂停自动注入；"
                        f"确认需要恢复请输入：接力 {amb_hid}"
                    )
                    return {
                        "action": "notice",
                        "reason": "ambiguous_branch_identity",
                        "packet": amb_pkt,
                        "markdown": msg,
                        "drift_files": [],
                    }

                if is_git and current_branch:
                    safe_cur_branch = redact_secrets(str(current_branch))
                    live_branch_token = (
                        str(live_git.get("branch_id") or safe_cur_branch)
                        if "[REDACTED]" in safe_cur_branch
                        else safe_cur_branch
                    )
                    unnotified: list[dict[str, Any]] = []
                    for p in git_active:
                        if p in ambiguous_git_active:
                            continue
                        if p.get("status") != "pending":
                            continue
                        notified = list(p.get("notified_branches") or [])
                        if live_branch_token not in notified and current_branch not in notified:
                            unnotified.append(p)

                    if not unnotified:
                        return {"action": "none", "packet": None, "markdown": "", "drift_files": []}

                    lines: list[str] = []
                    updated_packets: list[dict[str, Any]] = []
                    for p in unnotified:
                        notified = list(p.get("notified_branches") or [])
                        notified.append(live_branch_token)
                        up = {
                            **p,
                            "notified_branches": notified,
                            "updated_at": self._monotonic_epoch(),
                        }
                        saved_up = self._persist_packet_unlocked(up, index_obj)
                        updated_packets.append(saved_up)
                        p_branch = sanitize_untrusted_meta(
                            redact_secrets(
                                str((p.get("hard_facts", {}).get("git") or {}).get("branch") or "")
                            ),
                            max_chars=80,
                            strip_backticks=True,
                        )
                        p_title = sanitize_untrusted_meta(
                            _packet_title(p),
                            max_chars=60,
                            strip_backticks=True,
                        )
                        lines.append(
                            f"[提示] 其他分支 ({p_branch}) 有未消费交接包 {p['handoff_id']}（{p_title}）；"
                            "切回该分支可自动加载，此提示在当前分支仅显示一次。"
                        )
                    return {
                        "action": "cross_branch_notice",
                        "packet": None,
                        "packets": updated_packets,
                        "markdown": "\n".join(lines),
                        "drift_files": [],
                    }

                return {"action": "none", "packet": None, "markdown": "", "drift_files": []}

        if session_id and not defer_confirmable and leased_result is not None:
            leased_hid = str(leased_result["packet"]["handoff_id"])
            try:
                self.update_monitor(
                    session_id,
                    lambda m: {
                        **m,
                        "leased_packet_id": leased_hid,
                        "leased_workspace_id": ws.workspace_id,
                        "last_hook_heartbeat_at": time.time(),
                    },
                )
            except (LockTimeoutError, OSError, ValueError):
                pass
        assert leased_result is not None
        return leased_result

    def mark_lease_flushed(self, workspace_id: str, handoff_id: str, session_id: str) -> None:
        if not is_valid_workspace_id(workspace_id):
            raise ValueError(f"Invalid workspace_id: {workspace_id!r}")
        hid = handoff_id.strip().lower()
        ensure_secure_dir(self.data_dir)
        with acquire_hierarchy(
            self.data_dir,
            [workspace_id],
            include_global=True,
            timeout_ms=self.lock_timeout_ms,
        ):
            index_obj = self._load_or_rebuild_index_unlocked()
            pkt_path = self._packets_dir(workspace_id) / f"{hid}.json"
            pkt = self._read_packet_file(pkt_path)
            if (
                pkt is not None
                and pkt.get("status") == "leased"
                and pkt.get("leased_by_session") == session_id
            ):
                flushed_pkt = {
                    **pkt,
                    "lease_flushed": True,
                    "updated_at": self._monotonic_epoch(),
                }
                self._persist_packet_unlocked(flushed_pkt, index_obj)
        if session_id:
            try:
                self.update_monitor(
                    session_id,
                    lambda m: {
                        **m,
                        "leased_packet_id": hid,
                        "leased_workspace_id": workspace_id,
                        "last_hook_heartbeat_at": time.time(),
                    },
                )
            except (LockTimeoutError, OSError, ValueError):
                pass

    def rollback_unflushed_lease(
        self,
        workspace_id: str,
        handoff_id: str,
        prior_packet: Mapping[str, Any],
    ) -> None:
        if not is_valid_workspace_id(workspace_id):
            raise ValueError(f"Invalid workspace_id: {workspace_id!r}")
        hid = handoff_id.strip().lower()
        ensure_secure_dir(self.data_dir)
        with acquire_hierarchy(
            self.data_dir,
            [workspace_id],
            include_global=True,
            timeout_ms=self.lock_timeout_ms,
        ):
            index_obj = self._load_or_rebuild_index_unlocked()
            pkt_path = self._packets_dir(workspace_id) / f"{hid}.json"
            cur = self._read_packet_file(pkt_path)
            if cur is not None and cur.get("status") == "leased" and cur.get("lease_flushed") is False:
                restored = {
                    **dict(prior_packet),
                    "updated_at": self._monotonic_epoch(),
                }
                restored.pop("lease_flushed", None)
                self._persist_packet_unlocked(restored, index_obj)

    def confirm_lease_on_prompt(self, session_id: str) -> str | None:
        if not session_id or not session_id.strip() or not self.data_dir.is_dir():
            return None
        mon = self.read_monitor(session_id)
        leased_id = mon.get("leased_packet_id")
        leased_ws = mon.get("leased_workspace_id")
        if not (
            isinstance(leased_id, str)
            and re.match(r"^hf-[0-9a-f]{6}$", leased_id.lower())
            and is_valid_workspace_id(leased_ws)
        ):
            leased_id = None
            leased_ws = None

        if not (leased_id and leased_ws):
            # Fallback: inspect index.json without git calls
            if not self._index_path.is_file():
                return None
            try:
                idx = json.loads(self._index_path.read_text(encoding="utf-8"))
            except (OSError, ValueError):
                return None
            pmap = idx.get("packets") if isinstance(idx, Mapping) else None
            if not isinstance(pmap, Mapping):
                return None
            for hid, entry in pmap.items():
                cand_hid = str(hid).lower()
                cand_ws = str(entry.get("workspace_id") or "") if isinstance(entry, Mapping) else ""
                if (
                    isinstance(entry, Mapping)
                    and entry.get("status") == "leased"
                    and entry.get("leased_by_session") == session_id
                    and re.match(r"^hf-[0-9a-f]{6}$", cand_hid)
                    and is_valid_workspace_id(cand_ws)
                ):
                    leased_id = cand_hid
                    leased_ws = cand_ws
                    break
            if not (leased_id and leased_ws):
                return None

        ensure_secure_dir(self.data_dir)
        promoted: str | None = None
        with acquire_hierarchy(
            self.data_dir,
            [leased_ws],
            include_global=True,
            timeout_ms=self.lock_timeout_ms,
        ):
            index_obj = self._load_or_rebuild_index_unlocked()
            pkt_path = self._packets_dir(leased_ws) / f"{leased_id}.json"
            pkt = self._read_packet_file(pkt_path)
            if (
                pkt is not None
                and pkt.get("status") == "leased"
                and pkt.get("leased_by_session") == session_id
            ):
                if pkt.get("lease_flushed") is False:
                    # Output flush never completed; revert unconfirmed lease back to pending
                    reverted = dict(pkt)
                    reverted["status"] = "pending"
                    reverted["leased_by_session"] = None
                    reverted["leased_at"] = None
                    reverted.pop("lease_flushed", None)
                    reverted["updated_at"] = self._monotonic_epoch()
                    self._persist_packet_unlocked(reverted, index_obj)
                else:
                    now = self._monotonic_epoch()
                    consumed_pkt = {
                        **pkt,
                        "status": "consumed",
                        "consumed_at": now,
                        "consumed_by_session": session_id,
                        "updated_at": now,
                    }
                    self._persist_packet_unlocked(consumed_pkt, index_obj)
                    promoted = str(consumed_pkt["handoff_id"])

        try:
            self.update_monitor(
                session_id,
                lambda m: (
                    {**m, "leased_packet_id": None, "leased_workspace_id": None}
                    if (m.get("leased_packet_id") or m.get("leased_workspace_id"))
                    else m
                ),
            )
        except (LockTimeoutError, OSError, ValueError):
            pass
        return promoted

    @staticmethod
    def _check_workspace_compatibility(
        current_ws: WorkspaceIdentity,
        live_git: Mapping[str, Any],
        packet: Mapping[str, Any],
        *,
        allow_cross_workspace: bool,
    ) -> tuple[bool, str | None]:
        pkt_ws_id = str(packet["workspace_id"])
        if pkt_ws_id == current_ws.workspace_id:
            return False, None

        pkt_hf = packet.get("hard_facts") if isinstance(packet.get("hard_facts"), Mapping) else {}
        pkt_root = str(pkt_hf.get("canonical_root") or "")
        pkt_git = pkt_hf.get("git") if isinstance(pkt_hf.get("git"), Mapping) else {}

        live_common = live_git.get("git_common_dir")
        pkt_common = pkt_git.get("git_common_dir")
        if live_common and pkt_common and str(live_common) == str(pkt_common):
            return True, f"来自同仓库兄弟 git worktree（原路径: {pkt_root}）"

        try:
            cur_resolved = str(Path(current_ws.canonical_root).resolve())
        except OSError:
            cur_resolved = current_ws.canonical_root
        try:
            pkt_resolved = str(Path(pkt_root).resolve()) if pkt_root else ""
        except OSError:
            pkt_resolved = pkt_root

        live_super = str(live_git.get("superproject_root") or "")
        pkt_super = str(pkt_git.get("superproject_root") or "")
        if (pkt_super and pkt_super == cur_resolved) or (
            live_super and live_super == pkt_resolved
        ):
            return True, f"来自关联父子 Git Submodule（原路径: {pkt_root}）"

        if allow_cross_workspace:
            return True, f"已显式授权跨工作区认领（原路径: {pkt_root}）"

        raise CrossWorkspaceClaimError(
            f"Packet {packet['handoff_id']} belongs to another workspace ({pkt_root}). "
            "Pass --allow-cross-workspace to claim it explicitly."
        )

    def _quarantine_corrupt_packet_file_unlocked(self, workspace_id: str, norm_hid: str) -> None:
        pkt_dir = verify_managed_subpath(self.data_dir, self._packets_dir(workspace_id))
        json_corrupt = pkt_dir / f"{norm_hid}.json"
        quarantined = pkt_dir / f"{norm_hid}.json.corrupt"
        try:
            if json_corrupt.is_symlink():
                json_corrupt.unlink(missing_ok=True)
            elif json_corrupt.is_file():
                os.replace(str(json_corrupt), str(quarantined))
        except OSError:
            pass

    def claim_packet(
        self,
        cwd: str | Path,
        *,
        handoff_id: str | None = None,
        session_id: str | None = None,
        reclaim: bool = False,
        allow_cross_workspace: bool = False,
    ) -> dict[str, Any]:
        ws = resolve_workspace_identity(cwd)
        live_git = collect_git_facts(cwd)
        ws = self._reconcile_ws_with_git(ws, live_git)
        ensure_secure_dir(self.data_dir, workspace_roots=[ws.canonical_root])

        # Resolve target workspace_id first if handoff_id is specified
        target_ws_ids = [ws.workspace_id]
        corrupt_recovery_ws: str | None = None
        if handoff_id:
            norm_hid = handoff_id.strip().lower()
            if not re.match(r"^hf-[0-9a-f]{6}$", norm_hid):
                raise KeyError(f"Handoff packet not found: {handoff_id}")
            with acquire_hierarchy(
                self.data_dir,
                [ws.workspace_id],
                include_global=True,
                timeout_ms=self.lock_timeout_ms,
            ):
                idx = self._load_or_rebuild_index_unlocked()
                found = self._find_packet_anywhere_unlocked(handoff_id, idx)
                if found is not None:
                    pre_pkt, _ = found
                    target_ws_ids = sorted({ws.workspace_id, str(pre_pkt["workspace_id"])})
                else:
                    # Check if explicit handoff_id refers to a corrupt .json (or quarantined .json.corrupt) whose cached .md survives
                    cand_ws_list: list[str] = [ws.workspace_id]
                    pmap = idx.get("packets") if isinstance(idx, Mapping) else None
                    if isinstance(pmap, Mapping) and isinstance(pmap.get(norm_hid), Mapping):
                        idx_ws = str(pmap[norm_hid].get("workspace_id") or "")
                        if is_valid_workspace_id(idx_ws) and idx_ws not in cand_ws_list:
                            cand_ws_list.insert(0, idx_ws)
                    ws_root_dir = self.data_dir / "workspaces"
                    if ws_root_dir.is_dir() and not ws_root_dir.is_symlink():
                        try:
                            for entry_ws in sorted(ws_root_dir.iterdir(), key=lambda p: p.name):
                                if (
                                    not entry_ws.is_symlink()
                                    and entry_ws.is_dir()
                                    and is_valid_workspace_id(entry_ws.name)
                                    and entry_ws.name not in cand_ws_list
                                ):
                                    cand_ws_list.append(entry_ws.name)
                        except OSError:
                            pass

                    matched_corrupt_ws: str | None = None
                    for cand_ws in cand_ws_list:
                        md_fallback = self._packets_dir(cand_ws) / f"{norm_hid}.md"
                        json_corrupt = self._packets_dir(cand_ws) / f"{norm_hid}.json"
                        json_quarantined = self._packets_dir(cand_ws) / f"{norm_hid}.json.corrupt"
                        try:
                            has_corrupt_src = (
                                json_corrupt.is_file()
                                or json_corrupt.is_symlink()
                                or json_quarantined.is_file()
                            )
                            has_valid_md = md_fallback.is_file() and not md_fallback.is_symlink()
                            quarantined_only = json_quarantined.is_file() and not json_corrupt.exists()
                        except OSError:
                            continue
                        if has_corrupt_src and has_valid_md:
                            if quarantined_only and not reclaim:
                                raise ValueError(
                                    f"Packet {norm_hid} was already recovered and consumed; "
                                    "pass --reclaim to force re-reading its cached Markdown."
                                )
                            matched_corrupt_ws = cand_ws
                            break

                    if matched_corrupt_ws is not None:
                        corrupt_recovery_ws = matched_corrupt_ws
                        target_ws_ids = sorted({ws.workspace_id, matched_corrupt_ws})
                    else:
                        raise KeyError(f"Handoff packet not found: {handoff_id}")

        with acquire_hierarchy(
            self.data_dir,
            target_ws_ids,
            include_global=True,
            timeout_ms=self.lock_timeout_ms,
        ):
            index_obj = self._load_or_rebuild_index_unlocked()
            if handoff_id:
                found = self._find_packet_anywhere_unlocked(handoff_id, index_obj)
                if found is None:
                    norm_hid = handoff_id.strip().lower()
                    if corrupt_recovery_ws is not None:
                        if corrupt_recovery_ws != ws.workspace_id and not allow_cross_workspace:
                            raise CrossWorkspaceClaimError(
                                f"Corrupt packet {norm_hid} belongs to another workspace; "
                                "pass --allow-cross-workspace to recover its cached Markdown."
                            )
                        md_fallback = self._packets_dir(corrupt_recovery_ws) / f"{norm_hid}.md"
                        try:
                            recovered_md = redact_secrets(md_fallback.read_text(encoding="utf-8"))
                        except (OSError, ValueError) as exc:
                            raise KeyError(f"Handoff packet not found or unrecoverable: {handoff_id}") from exc
                        self._quarantine_corrupt_packet_file_unlocked(corrupt_recovery_ws, norm_hid)
                        banner = (
                            f"[⚠️ RECOVERED CACHED MARKDOWN `{norm_hid}`] "
                            "权威 JSON 记录已损坏，以下内容恢复自写入事务步骤 ① 的预渲染 Markdown 缓存：\n\n"
                        )
                        pmap = index_obj.setdefault("packets", {})
                        if isinstance(pmap, dict):
                            prior_idx = pmap.get(norm_hid)
                            updated_idx_entry = (
                                dict(prior_idx)
                                if isinstance(prior_idx, Mapping)
                                else {
                                    "handoff_id": norm_hid,
                                    "workspace_id": corrupt_recovery_ws,
                                }
                            )
                            updated_idx_entry["status"] = "consumed"
                            updated_idx_entry["corrupt"] = True
                            updated_idx_entry["updated_at"] = self._monotonic_epoch()
                            pmap[norm_hid] = updated_idx_entry
                            self._write_index_unlocked(index_obj)
                        return {
                            "packet": {
                                "handoff_id": norm_hid,
                                "workspace_id": corrupt_recovery_ws,
                                "status": "consumed",
                                "recovered_from_markdown_cache": True,
                            },
                            "markdown": banner + recovered_md,
                            "drift_files": [],
                            "cross_workspace": corrupt_recovery_ws != ws.workspace_id,
                        }
                    raise KeyError(f"Handoff packet not found: {handoff_id}")
                pkt, index_obj = found
            else:
                ws_pkts, ws_complete, ws_corrupt = self._load_workspace_packets_with_details_unlocked(
                    ws.workspace_id
                )
                if not ws_complete:
                    raise ValueError(
                        "Workspace packet directory could not be read completely; "
                        "fix permissions or pass an explicit packet ID to claim manually."
                    )
                corrupt_active = self._find_corrupt_active_hids_unlocked(
                    ws.workspace_id, ws_corrupt, index_obj, live_git
                )
                if corrupt_active:
                    raise ValueError(
                        f"Workspace has corrupt active handoff packet(s) ({', '.join(corrupt_active[:5])}); "
                        "pass an explicit packet ID to claim manually."
                    )
                candidates = [
                    p
                    for p in ws_pkts
                    if p.get("status") in ("pending", "leased")
                ]
                if not candidates:
                    raise KeyError("No active pending/leased handoff packet found for workspace")

                if live_git.get("git_probe_status") == "probe_error":
                    ids = ", ".join(str(p["handoff_id"]) for p in candidates[:5])
                    raise ValueError(
                        f"Unable to verify live Git state for implicit claim; "
                        f"pass an explicit packet ID (active: {ids})."
                    )

                if live_git.get("is_git_repo"):
                    cur_branch = live_git.get("branch")
                    same_b = [
                        p
                        for p in candidates
                        if _same_git_branch(
                            live_git, (p.get("hard_facts", {}).get("git") or {})
                        )
                    ]
                    if not same_b:
                        unverifiable = [
                            p
                            for p in candidates
                            if _derive_git_branch_id((p.get("hard_facts", {}).get("git") or {})) is None
                        ]
                        if len(unverifiable) == len(candidates):
                            ids = ", ".join(str(p["handoff_id"]) for p in unverifiable[:5])
                            raise ValueError(
                                f"Active packet(s) lack verifiable Git branch metadata ({ids}); "
                                "pass an explicit packet ID to claim manually."
                            )
                        other_ids = ", ".join(
                            f"{p['handoff_id']} ({(p.get('hard_facts', {}).get('git') or {}).get('branch')})"
                            for p in candidates[:5]
                        )
                        suffix = f"; other branches have active packets: {other_ids}" if other_ids else ""
                        raise KeyError(
                            f"No active pending/leased handoff packet found for current branch '{cur_branch}'{suffix}"
                        )
                    candidates = same_b
                else:
                    nongit_candidates = [
                        p
                        for p in candidates
                        if not bool((p.get("hard_facts", {}).get("git") or {}).get("is_git_repo"))
                        and (p.get("hard_facts", {}).get("git") or {}).get("git_probe_status") != "probe_error"
                    ]
                    if not nongit_candidates:
                        ids = ", ".join(str(p["handoff_id"]) for p in candidates[:5])
                        raise ValueError(
                            f"Active packet(s) ({ids}) require verifiable Git metadata which is currently unavailable; "
                            "pass an explicit packet ID to claim manually."
                        )
                    candidates = nongit_candidates
                pkt = candidates[0]

            is_cross, cross_note = self._check_workspace_compatibility(
                ws,
                live_git,
                pkt,
                allow_cross_workspace=allow_cross_workspace,
            )

            status = str(pkt["status"])
            if status == "draft":
                raise ValueError(f"Packet {pkt['handoff_id']} is an uncommitted draft")

            if status in ("consumed", "superseded", "cancelled", "archived_orphan") and not reclaim:
                raise ValueError(
                    f"Packet {pkt['handoff_id']} already has status '{status}'; "
                    "pass --reclaim to force re-reading it."
                )

            if status == "leased" and not reclaim:
                leased_owner = str(pkt.get("leased_by_session") or "")
                if (
                    leased_owner
                    and leased_owner != (session_id or "")
                    and not self._is_zero_turn_empty_lease(cwd, leased_owner)
                ):
                    raise ValueError(
                        f"Packet {pkt['handoff_id']} is actively leased by session '{leased_owner}'; "
                        "pass --reclaim to take over."
                    )

            now = self._monotonic_epoch()
            raw_md = self._load_or_heal_markdown_unlocked(pkt)

            if status == "backup":
                saved = pkt
            else:
                updated_pkt = {
                    **pkt,
                    "status": "consumed",
                    "consumed_at": now,
                    "consumed_by_session": session_id or pkt.get("consumed_by_session"),
                    "updated_at": now,
                }
                saved = self._persist_packet_unlocked(updated_pkt, index_obj)

            pgit = (saved.get("hard_facts") or {}).get("git") or {}
            drift_files: list[str] = []
            if (
                not is_cross
                and live_git.get("is_git_repo")
                and pgit.get("is_git_repo")
                and live_git.get("git_probe_status") != "probe_error"
                and pgit.get("git_probe_status") != "probe_error"
            ):
                if not _same_git_branch(live_git, pgit):
                    drift_files.append(
                        f"(当前分支已变更: {pgit.get('branch') or 'unknown'} -> {live_git.get('branch') or 'unknown'})"
                    )
                if live_git.get("head_commit") != pgit.get("head_commit"):
                    old_h = str(pgit.get("head_commit") or "unborn")[:12]
                    new_h = str(live_git.get("head_commit") or "unborn")[:12]
                    drift_files.append(f"(HEAD commit 已变更: {old_h} -> {new_h})")
                if live_git.get("sequencer_state") != pgit.get("sequencer_state"):
                    drift_files.append(
                        f"(Git 进行态已变更: {pgit.get('sequencer_state') or 'clean'} -> {live_git.get('sequencer_state') or 'clean'})"
                    )
                if live_git.get("worktree_fingerprint") != pgit.get("worktree_fingerprint"):
                    wt_drifted = compute_drift_files(pgit, live_git)
                    if wt_drifted:
                        drift_files.extend(wt_drifted)
                    elif not drift_files:
                        drift_files.append("(工作树状态已变更)")

            decorated = decorate_for_injection(
                raw_md,
                saved,
                drift_files=drift_files,
                cross_workspace_note=cross_note,
                now_epoch=now,
            )
            self._gc_workspace_unlocked(str(saved["workspace_id"]), index_obj, dry_run=False)
            return {
                "packet": saved,
                "markdown": decorated,
                "drift_files": drift_files,
                "cross_workspace": is_cross,
            }

    def cancel_packet(self, cwd: str | Path, handoff_id: str) -> dict[str, Any]:
        ws = resolve_workspace_identity(cwd)
        hid = handoff_id.strip().lower()
        if not re.match(r"^hf-[0-9a-f]{6}$", hid):
            raise KeyError(f"Handoff packet not found: {handoff_id}")
        if not (self._packets_dir(ws.workspace_id) / f"{hid}.json").exists() and (
            self._has_other_workspace_candidates_unlocked(ws.workspace_id, active_only=False)
        ):
            ws = self._reconcile_ws_with_git(ws, collect_git_facts(cwd))
        ensure_secure_dir(self.data_dir, workspace_roots=[ws.canonical_root])
        with acquire_hierarchy(
            self.data_dir,
            [ws.workspace_id],
            include_global=True,
            timeout_ms=self.lock_timeout_ms,
        ):
            index_obj = self._load_or_rebuild_index_unlocked()
            pkt_path = self._packets_dir(ws.workspace_id) / f"{hid}.json"
            pkt = self._read_packet_file(pkt_path, expected_workspace_id=ws.workspace_id)
            if pkt is None:
                if pkt_path.is_file() or pkt_path.is_symlink():
                    self._quarantine_corrupt_packet_file_unlocked(ws.workspace_id, hid)
                    pmap = index_obj.get("packets")
                    if isinstance(pmap, dict):
                        pmap.pop(hid, None)
                    self._write_index_unlocked(index_obj)
                    return {
                        "handoff_id": hid,
                        "workspace_id": ws.workspace_id,
                        "status": "cancelled",
                    }
                found_elsewhere = self._find_packet_anywhere_unlocked(hid, index_obj)
                if found_elsewhere is not None:
                    other_pkt, _ = found_elsewhere
                    other_root = (other_pkt.get("hard_facts") or {}).get("canonical_root") or other_pkt.get(
                        "workspace_id"
                    )
                    raise CrossWorkspaceClaimError(
                        f"Packet {hid} belongs to another workspace ({other_root}) and cannot be cancelled here."
                    )
                raise KeyError(f"Handoff packet not found: {handoff_id}")

            cur_status = str(pkt.get("status"))
            if cur_status not in ("pending", "leased"):
                raise ValueError(
                    f"Cannot cancel packet {hid} with status '{cur_status}' "
                    "(only 'pending' or 'leased' packets can be cancelled)."
                )
            cancelled = {
                **pkt,
                "status": "cancelled",
                "updated_at": self._monotonic_epoch(),
            }
            return self._persist_packet_unlocked(cancelled, index_obj)

    def list_packets(
        self,
        cwd: str | Path,
        *,
        include_all: bool = False,
    ) -> list[dict[str, Any]]:
        if not self.data_dir.is_dir():
            return []
        if include_all:
            all_pkts = list(self._scan_all_packets_unlocked().values())
            all_pkts.sort(key=lambda p: float(p.get("created_at") or 0.0), reverse=True)
            return all_pkts
        ws = resolve_workspace_identity(cwd)
        if self._has_other_workspace_candidates_unlocked(ws.workspace_id, active_only=False):
            ws = self._reconcile_ws_with_git(ws, collect_git_facts(cwd))
        return self._load_workspace_packets_unlocked(ws.workspace_id)

    def _delete_packet_files_unlocked(
        self,
        workspace_id: str,
        handoff_id: str,
        index_obj: dict[str, Any],
    ) -> None:
        self._mark_index_dirty_unlocked()
        hid = handoff_id.lower()
        pkt_dir = self._packets_dir(workspace_id)
        for ext in (".json", ".md"):
            try:
                (pkt_dir / f"{hid}{ext}").unlink(missing_ok=True)
            except OSError:
                pass
        packets_map = index_obj.get("packets")
        if isinstance(packets_map, dict):
            packets_map.pop(hid, None)

    def _should_archive_orphan(self, packet: Mapping[str, Any]) -> str | None:
        hf = packet.get("hard_facts") if isinstance(packet.get("hard_facts"), Mapping) else {}
        canonical_root = str(hf.get("canonical_root") or "")
        if not canonical_root or not Path(canonical_root).exists():
            return "workspace_deleted"

        git = hf.get("git") if isinstance(hf.get("git"), Mapping) else {}
        if not git.get("is_git_repo"):
            return None

        branch = git.get("branch")
        branch_ref = git.get("branch_ref")
        branch_id = git.get("branch_id")
        is_detached = _is_git_detached(git)
        head_commit = git.get("head_commit")
        # Unborn branch exemption: NEVER archive head_commit is None
        if head_commit is None:
            return None

        if not is_detached and isinstance(branch, str) and branch:
            liveness = check_branch_liveness(
                canonical_root,
                branch,
                str(head_commit),
                branch_ref=str(branch_ref) if isinstance(branch_ref, str) else None,
                branch_id=str(branch_id) if isinstance(branch_id, str) else None,
                is_detached=False,
            )
            if liveness == "deleted":
                return "branch_deleted"
            return None

        if is_detached and isinstance(head_commit, str) and head_commit:
            try:
                sym = run_git_readonly(canonical_root, ["symbolic-ref", "--quiet", "HEAD"])
            except (OSError, subprocess.SubprocessError):
                return None
            if sym.returncode == 0 and not is_commit_reachable(canonical_root, head_commit):
                return "detached_unreachable"
        return None

    def _is_deleted_empty_workspace_candidate_unlocked(
        self,
        workspace_id: str,
        *,
        surviving_packets_count: int | None = None,
    ) -> bool:
        ws_dir = self._workspace_dir(workspace_id)
        meta_file = ws_dir / "workspace.json"
        canonical_missing = False
        if meta_file.is_file() and not meta_file.is_symlink():
            try:
                meta = json.loads(meta_file.read_text(encoding="utf-8"))
                croot = meta.get("canonical_root") if isinstance(meta, Mapping) else None
                if isinstance(croot, str) and croot and not Path(croot).exists():
                    canonical_missing = True
            except (OSError, ValueError):
                return False
        elif not meta_file.exists():
            # Self-heal previously half-cleaned workspace directory with no workspace.json
            canonical_missing = True
        if not canonical_missing:
            return False
        if surviving_packets_count is not None:
            return surviving_packets_count == 0
        pkt_dir = self._packets_dir(workspace_id)
        if not pkt_dir.exists():
            return True
        try:
            return not any(
                p.name.startswith("hf-") and p.name.endswith(".json")
                for p in pkt_dir.iterdir()
            )
        except OSError:
            return False

    def _remove_empty_deleted_workspace_dir(self, workspace_id: str) -> bool:
        """Safely tear down an empty deleted workspace directory holding .global.lock + non-blocking ws_lock."""
        if not is_valid_workspace_id(workspace_id):
            return False
        try:
            ws_dir = verify_managed_subpath(self.data_dir, self._workspace_dir(workspace_id))
        except ValueError:
            return False
        if not ws_dir.is_dir() or ws_dir.is_symlink():
            return False

        ws_lock = ws_dir / ".lock"
        try:
            with file_lock(
                self.data_dir / ".global.lock",
                timeout_ms=self.lock_timeout_ms,
                root_dir=self.data_dir,
            ):
                if not ws_dir.is_dir() or ws_dir.is_symlink():
                    return False
                if ws_lock.is_symlink():
                    return False
                # Acquire ws_lock non-blockingly (timeout_ms=0 -> zero deadlock risk) while holding .global.lock
                with file_lock(ws_lock, timeout_ms=0, root_dir=self.data_dir):
                    if not self._is_deleted_empty_workspace_candidate_unlocked(workspace_id):
                        return False
                    try:
                        ws_entries = [e.name for e in ws_dir.iterdir()]
                    except OSError:
                        return False
                    if any(name not in (".lock", "workspace.json", "packets") for name in ws_entries):
                        return False

                    pkt_dir = ws_dir / "packets"
                    if pkt_dir.exists():
                        if pkt_dir.is_symlink() or not pkt_dir.is_dir():
                            return False
                        try:
                            for pf in list(pkt_dir.iterdir()):
                                if pf.name.startswith("hf-") and pf.name.endswith(".json"):
                                    return False
                            for pf in list(pkt_dir.iterdir()):
                                if pf.name.startswith("hf-") and (
                                    pf.name.endswith(".json.corrupt") or pf.suffix == ".md"
                                ):
                                    pf.unlink(missing_ok=True)
                            pkt_dir.rmdir()
                        except OSError:
                            return False

                    try:
                        (ws_dir / "workspace.json").unlink(missing_ok=True)
                        if os.name != "nt":
                            ws_lock.unlink(missing_ok=True)
                    except OSError:
                        return False

                try:
                    ws_lock.unlink(missing_ok=True)
                    ws_dir.rmdir()
                    return True
                except OSError:
                    return False
        except (LockTimeoutError, OSError, ValueError):
            return False

    def _gc_workspace_unlocked(
        self,
        workspace_id: str,
        index_obj: dict[str, Any],
        *,
        dry_run: bool,
    ) -> dict[str, int]:
        stats = {
            "drafts_removed": 0,
            "orphans_archived": 0,
            "backups_evicted": 0,
            "consumed_evicted": 0,
            "archived_evicted": 0,
        }
        now = time.time()
        packets = self._load_workspace_packets_unlocked(workspace_id)
        if not packets:
            return stats

        index_dirty = False
        surviving: list[dict[str, Any]] = []

        for pkt in packets:
            hid = str(pkt["handoff_id"]).lower()
            st = str(pkt["status"])
            created_at = float(pkt.get("created_at") or 0.0)

            if st == "draft" and (now - created_at) > _DRAFT_TTL_SECONDS:
                stats["drafts_removed"] += 1
                if not dry_run:
                    self._delete_packet_files_unlocked(workspace_id, hid, index_obj)
                    index_dirty = True
                continue

            if st in ("pending", "leased"):
                reason = self._should_archive_orphan(pkt)
                if reason is not None:
                    stats["orphans_archived"] += 1
                    archived_pkt = {
                        **pkt,
                        "status": "archived_orphan",
                        "orphan_reason": reason,
                        "updated_at": self._monotonic_epoch(),
                    }
                    if not dry_run:
                        archived_pkt = self._persist_packet_unlocked(archived_pkt, index_obj)
                    surviving.append(archived_pkt)
                    continue

            surviving.append(pkt)

        # Independent split-pool rolling retention caps
        backups = [p for p in surviving if p.get("status") == "backup"]
        backups.sort(key=lambda p: float(p.get("created_at") or 0.0), reverse=True)
        for old_bk in backups[_BACKUP_POOL_CAP:]:
            stats["backups_evicted"] += 1
            if not dry_run:
                self._delete_packet_files_unlocked(workspace_id, str(old_bk["handoff_id"]), index_obj)
                index_dirty = True

        consumed = [p for p in surviving if p.get("status") == "consumed"]
        consumed.sort(
            key=lambda p: (
                float(p.get("consumed_at") or p.get("updated_at") or 0.0),
                float(p.get("created_at") or 0.0),
            ),
            reverse=True,
        )
        for old_con in consumed[_CONSUMED_POOL_CAP:]:
            stats["consumed_evicted"] += 1
            if not dry_run:
                self._delete_packet_files_unlocked(workspace_id, str(old_con["handoff_id"]), index_obj)
                index_dirty = True

        archived = [
            p
            for p in surviving
            if p.get("status") in ("superseded", "cancelled", "archived_orphan")
        ]
        archived.sort(
            key=lambda p: (
                float(p.get("updated_at") or 0.0),
                float(p.get("created_at") or 0.0),
            ),
            reverse=True,
        )
        for old_arc in archived[_ARCHIVE_POOL_CAP:]:
            stats["archived_evicted"] += 1
            if not dry_run:
                self._delete_packet_files_unlocked(workspace_id, str(old_arc["handoff_id"]), index_obj)
                index_dirty = True

        # Evict quarantined *.json.corrupt artifacts beyond archive retention cap
        pkt_dir = self._packets_dir(workspace_id)
        if pkt_dir.is_dir() and not pkt_dir.is_symlink():
            try:
                quarantined_files = sorted(
                    (
                        p
                        for p in pkt_dir.iterdir()
                        if not p.is_symlink()
                        and p.is_file()
                        and p.name.startswith("hf-")
                        and p.name.endswith(".json.corrupt")
                    ),
                    key=lambda p: p.stat().st_mtime,
                    reverse=True,
                )
            except OSError:
                quarantined_files = []
            for old_qf in quarantined_files[_ARCHIVE_POOL_CAP:]:
                stats["archived_evicted"] += 1
                if not dry_run:
                    q_hid = old_qf.name[: -len(".json.corrupt")].lower()
                    try:
                        old_qf.unlink(missing_ok=True)
                        if not (pkt_dir / f"{q_hid}.json").exists():
                            (pkt_dir / f"{q_hid}.md").unlink(missing_ok=True)
                    except OSError:
                        pass
                    pmap = index_obj.get("packets")
                    if isinstance(pmap, dict):
                        pmap.pop(q_hid, None)
                    index_dirty = True

        if index_dirty and not dry_run:
            self._write_index_unlocked(index_obj)
        return stats

    def run_gc(
        self,
        *,
        workspace_id: str | None = None,
        all_workspaces: bool = False,
        dry_run: bool = False,
    ) -> dict[str, int]:
        totals = {
            "monitors_removed": 0,
            "tmp_removed": 0,
            "drafts_removed": 0,
            "orphans_archived": 0,
            "backups_evicted": 0,
            "consumed_evicted": 0,
            "archived_evicted": 0,
            "workspaces_removed": 0,
        }
        if not self.data_dir.is_dir():
            return totals
        validate_data_dir_safety(self.data_dir, require_managed_if_nonempty=True)
        if not dry_run:
            ensure_secure_dir(self.data_dir)

        now = time.time()

        # 1. Clean stale monitor files (>7d, verified monitor schema only) and stale managed *.tmp files (>1h)
        active_monitor_ws_refs: set[str] = set()
        mon_dir = verify_managed_subpath(self.data_dir, self.data_dir / "monitors")
        if mon_dir.exists() and not mon_dir.is_symlink() and mon_dir.is_dir():
            for mf in list(mon_dir.glob("*.json")):
                if mf.is_symlink() or not is_managed_monitor_file(mf):
                    continue
                try:
                    if (now - mf.stat().st_mtime) > _MONITOR_TTL_SECONDS:
                        totals["monitors_removed"] += 1
                        if not dry_run:
                            mf.unlink(missing_ok=True)
                            (mon_dir / f".{mf.stem}.lock").unlink(missing_ok=True)
                    else:
                        loaded_m = json.loads(mf.read_text(encoding="utf-8"))
                        ref_ws = loaded_m.get("leased_workspace_id") if isinstance(loaded_m, Mapping) else None
                        if is_valid_workspace_id(ref_ws):
                            active_monitor_ws_refs.add(str(ref_ws))
                except (OSError, ValueError):
                    continue
            if not dry_run:
                for lf in list(mon_dir.glob(".*.lock")):
                    if lf.is_symlink() or not lf.is_file():
                        continue
                    try:
                        if (now - lf.stat().st_mtime) > _MONITOR_TTL_SECONDS and not (
                            mon_dir / f"{lf.name[1:-5]}.json"
                        ).exists():
                            lf.unlink(missing_ok=True)
                    except OSError:
                        continue

        for tmp_file in iter_managed_temp_files(self.data_dir):
            try:
                if (now - tmp_file.stat().st_mtime) > _TMP_TTL_SECONDS:
                    totals["tmp_removed"] += 1
                    if not dry_run:
                        tmp_file.unlink(missing_ok=True)
            except OSError:
                continue

        ws_root = verify_managed_subpath(self.data_dir, self.data_dir / "workspaces")
        if not ws_root.exists() or ws_root.is_symlink() or not ws_root.is_dir():
            return totals

        if all_workspaces:
            target_ws_ids = sorted(
                p.name
                for p in ws_root.iterdir()
                if not p.is_symlink() and p.is_dir() and is_valid_workspace_id(p.name)
            )
        elif workspace_id:
            if not is_valid_workspace_id(workspace_id):
                raise ValueError(f"Invalid workspace_id: {workspace_id!r}")
            cand_ws_dir = verify_managed_subpath(self.data_dir, ws_root / workspace_id)
            target_ws_ids = [workspace_id] if (cand_ws_dir.is_dir() and not cand_ws_dir.is_symlink()) else []
        else:
            target_ws_ids = []

        if not target_ws_ids:
            return totals

        if dry_run:
            ro_index: dict[str, Any] = {"packets": self._read_existing_index_packets_best_effort()}
            for ws_id in target_ws_ids:
                before_count = len(self._load_workspace_packets_unlocked(ws_id))
                pkt_dir = self._packets_dir(ws_id)
                quarantined_evicted = 0
                if pkt_dir.is_dir() and not pkt_dir.is_symlink():
                    try:
                        q_total = sum(
                            1
                            for p in pkt_dir.iterdir()
                            if not p.is_symlink()
                            and p.is_file()
                            and p.name.startswith("hf-")
                            and p.name.endswith(".json.corrupt")
                        )
                        quarantined_evicted = max(0, q_total - _ARCHIVE_POOL_CAP)
                    except OSError:
                        quarantined_evicted = 0
                sub = self._gc_workspace_unlocked(ws_id, ro_index, dry_run=True)
                for k, v in sub.items():
                    totals[k] += v
                if all_workspaces and ws_id not in active_monitor_ws_refs:
                    json_evicted_count = (
                        sub["drafts_removed"]
                        + sub["backups_evicted"]
                        + sub["consumed_evicted"]
                        + max(0, sub["archived_evicted"] - quarantined_evicted)
                    )
                    remaining_est = max(0, before_count - json_evicted_count)
                    if self._is_deleted_empty_workspace_candidate_unlocked(
                        ws_id, surviving_packets_count=remaining_est
                    ):
                        totals["workspaces_removed"] += 1
            return totals

        removable_ws_ids: list[str] = []
        with acquire_hierarchy(
            self.data_dir,
            target_ws_ids,
            include_global=True,
            timeout_ms=self.lock_timeout_ms,
        ):
            index_obj = self._load_or_rebuild_index_unlocked()
            for ws_id in target_ws_ids:
                sub = self._gc_workspace_unlocked(ws_id, index_obj, dry_run=False)
                for k, v in sub.items():
                    totals[k] += v

                if (
                    all_workspaces
                    and ws_id not in active_monitor_ws_refs
                    and self._is_deleted_empty_workspace_candidate_unlocked(ws_id)
                ):
                    removable_ws_ids.append(ws_id)

        for ws_id in removable_ws_ids:
            if self._remove_empty_deleted_workspace_dir(ws_id):
                totals["workspaces_removed"] += 1

        return totals

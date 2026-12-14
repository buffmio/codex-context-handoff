"""Secure PLUGIN_DATA path resolution, atomic writes, and workspace identity."""

from __future__ import annotations

import json
import os
import re
import stat
import sys
import time
from pathlib import Path

TYPE_CHECKING = False
if TYPE_CHECKING:
    from typing import Mapping, Sequence

PLUGIN_NAME = "codex-context-handoff"
MARKER_FILENAME = ".codex_handoff_root"
ANCHOR_FILENAME = ".data_root_anchor"
INDEX_DIRTY_FILENAME = ".index_dirty"

MANAGED_TOP_LEVEL_NAMES = frozenset(
    {
        MARKER_FILENAME,
        ANCHOR_FILENAME,
        INDEX_DIRTY_FILENAME,
        "index.json",
        ".global.lock",
        "workspaces",
        "monitors",
    }
)
_TOP_LEVEL_MANAGED_TMP_RE = re.compile(
    r"^\.(?:index\.json|\.codex_handoff_root|\.data_root_anchor|\.index_dirty)\.[0-9a-f]{12}\.tmp$"
)
_MARKER_INFLIGHT_TMP_RE = re.compile(r"^\.\.codex_handoff_root\.[0-9a-f]{12}\.tmp$")
_MANAGED_SUBDIR_TMP_RE = re.compile(r"^\.[A-Za-z0-9_.-]+\.[0-9a-f]{12}\.tmp$")
_MONITOR_LOCK_RE = re.compile(r"^\.[A-Za-z0-9._-]{1,120}\.lock$")
_PACKET_ID_VAL_RE = re.compile(r"^hf-[0-9a-f]{6}$")
WORKSPACE_ID_RE = re.compile(r"^[a-z0-9][a-z0-9-]{0,32}-[0-9a-f]{12}$")


def is_valid_workspace_id(val: object) -> bool:
    return isinstance(val, str) and bool(WORKSPACE_ID_RE.match(val))
_MONITOR_RECOGNIZED_KEYS = frozenset(
    {
        "last_hook_heartbeat_at",
        "byte_offset",
        "baseline_byte_offset",
        "turn_count",
        "consecutive_hard_failures",
        "repeated_cmd_failures",
        "last_failed_cmd",
        "last_single_turn_tokens",
        "model_context_window",
        "last_nudge_turn",
        "last_level",
        "pending_compact_notice",
        "leased_packet_id",
        "leased_workspace_id",
        "pending_user_mirror",
        "transcript_name",
    }
)
_MONITOR_SIGNATURE_KEYS = frozenset(
    {
        "last_hook_heartbeat_at",
        "leased_packet_id",
        "leased_workspace_id",
        "pending_compact_notice",
        "baseline_byte_offset",
        "last_nudge_turn",
        "pending_user_mirror",
        "consecutive_hard_failures",
        "repeated_cmd_failures",
        "transcript_name",
    }
)


def _is_nonneg_int(val: object) -> bool:
    return not isinstance(val, bool) and isinstance(val, int) and val >= 0


def _is_valid_monitor_field(key: str, val: object) -> bool:
    if key == "last_hook_heartbeat_at":
        return val is None or (not isinstance(val, bool) and isinstance(val, (int, float)) and val >= 0)
    if key in (
        "byte_offset",
        "baseline_byte_offset",
        "turn_count",
        "consecutive_hard_failures",
        "repeated_cmd_failures",
    ):
        return _is_nonneg_int(val)
    if key in ("last_single_turn_tokens", "model_context_window", "last_nudge_turn"):
        return val is None or _is_nonneg_int(val)
    if key == "last_failed_cmd":
        return isinstance(val, str)
    if key == "last_level":
        return isinstance(val, str) and val in ("normal", "warn", "critical")
    if key in ("pending_compact_notice", "leased_packet_id"):
        return val is None or (isinstance(val, str) and bool(_PACKET_ID_VAL_RE.match(val)))
    if key == "leased_workspace_id":
        return val is None or is_valid_workspace_id(val)
    if key == "pending_user_mirror":
        return val is None or (
            isinstance(val, list)
            and len(val) == 2
            and isinstance(val[0], str)
            and isinstance(val[1], str)
            and val[1].startswith("sha256:")
        )
    if key == "transcript_name":
        return val is None or (
            isinstance(val, str)
            and 0 < len(val) <= 260
            and "/" not in val
            and "\\" not in val
        )
    return False


def is_managed_monitor_file(path: Path) -> bool:
    """Verify a monitors/*.json file strictly conforms to plugin monitor schema & value types."""
    if path.is_symlink() or not path.is_file():
        return False
    try:
        loaded = json.loads(path.read_bytes().decode("utf-8"))
    except (OSError, ValueError):
        return False
    if not isinstance(loaded, dict) or not loaded:
        return False
    keys = set(loaded.keys())
    if not keys.issubset(_MONITOR_RECOGNIZED_KEYS):
        return False
    if not any(k in _MONITOR_SIGNATURE_KEYS for k in keys):
        return False
    return all(_is_valid_monitor_field(k, v) for k, v in loaded.items())


def _is_inflight_marker_bootstrap_only(entries: Sequence[str]) -> bool:
    """Allow only the transient atomic marker/lock creation window on a brand-new root."""
    return bool(entries) and all(
        _MARKER_INFLIGHT_TMP_RE.match(name) or name == ".global.lock" for name in entries
    )


class WorkspaceIdentity:
    __slots__ = ("canonical_root", "normalized_key", "workspace_id", "exists")

    def __init__(
        self,
        canonical_root: str,
        normalized_key: str,
        workspace_id: str,
        exists: bool,
    ) -> None:
        self.canonical_root = canonical_root
        self.normalized_key = normalized_key
        self.workspace_id = workspace_id
        self.exists = exists

    def __eq__(self, other: object) -> bool:
        if not isinstance(other, WorkspaceIdentity):
            return NotImplemented
        return (
            self.canonical_root == other.canonical_root
            and self.normalized_key == other.normalized_key
            and self.workspace_id == other.workspace_id
            and self.exists == other.exists
        )

    def __repr__(self) -> str:
        return (
            f"WorkspaceIdentity(canonical_root={self.canonical_root!r}, "
            f"normalized_key={self.normalized_key!r}, "
            f"workspace_id={self.workspace_id!r}, exists={self.exists!r})"
        )


def resolve_plugin_root() -> Path:
    return Path(__file__).resolve().parents[2]


def resolve_codex_home(env: Mapping[str, str] | None = None) -> Path:
    environ = os.environ if env is None else env
    raw = environ.get("CODEX_HOME", "").strip()
    if raw:
        return Path(raw).expanduser().resolve()
    return (Path.home() / ".codex").resolve()


def _chmod_if_posix(path: Path, mode: int) -> None:
    if os.name != "nt":
        try:
            st = os.lstat(path)
            if stat.S_ISLNK(st.st_mode):
                raise ValueError(f"Refusing chmod on symlink inside PLUGIN_DATA: {path}")
            os.chmod(path, mode)
        except OSError:
            pass


def _mkdir_private(path: Path) -> Path:
    if path.is_symlink():
        raise ValueError(f"Refusing symlinked directory inside PLUGIN_DATA: {path}")
    if not path.exists():
        parent = path.parent
        if parent != path and not parent.exists():
            _mkdir_private(parent)
        elif parent.is_symlink():
            raise ValueError(f"Refusing symlinked parent directory inside PLUGIN_DATA: {parent}")
        path.mkdir(mode=0o700, exist_ok=True)
    if path.is_symlink():
        raise ValueError(f"Refusing symlinked directory inside PLUGIN_DATA: {path}")
    _chmod_if_posix(path, 0o700)
    return path


def verify_managed_subpath(root_dir: Path, target: Path) -> Path:
    """Verify target lies strictly inside root_dir with zero symlinked path components."""
    root_exp = Path(root_dir).expanduser()
    if root_exp.is_symlink():
        raise ValueError(f"Refusing symlinked PLUGIN_DATA root: {root_dir}")
    resolved_root = root_exp.resolve()
    target_exp = Path(target).expanduser()
    rel: Path | None = None
    for cand_root in (root_exp, resolved_root):
        try:
            rel = target_exp.relative_to(cand_root)
            break
        except ValueError:
            continue
    if rel is None:
        for anc in (target_exp, *target_exp.parents):
            try:
                if anc.exists() and not anc.is_symlink() and anc.resolve() == resolved_root:
                    rel = target_exp.relative_to(anc)
                    break
            except (OSError, ValueError):
                continue
    if rel is None:
        raise ValueError(f"Managed path {target} escapes PLUGIN_DATA root {resolved_root}")
    cur = resolved_root
    for part in rel.parts:
        if part in ("", ".", ".."):
            raise ValueError(f"Invalid relative segment in managed path: {target}")
        cur = cur / part
        try:
            st = os.lstat(cur)
        except FileNotFoundError:
            continue
        except OSError as exc:
            raise ValueError(f"Unable to inspect managed path {cur}: {exc}") from exc
        if stat.S_ISLNK(st.st_mode):
            raise ValueError(f"Refusing symlinked managed path inside PLUGIN_DATA: {cur}")
    if not _is_within_root(cur.resolve(strict=False), resolved_root):
        raise ValueError(f"Managed path {cur} resolves outside PLUGIN_DATA root {resolved_root}")
    return cur


def validate_data_dir_safety(
    candidate: Path,
    *,
    workspace_roots: Sequence[str | Path] = (),
    require_managed_if_nonempty: bool = True,
) -> Path:
    """Verify candidate data_dir is not a system root, active workspace, or unmanaged non-empty directory."""
    expanded = Path(candidate).expanduser()
    if expanded.is_symlink():
        raise ValueError(f"Refusing symlinked PLUGIN_DATA root: {candidate}")
    resolved = expanded.resolve()

    if resolved == resolved.parent:
        raise ValueError(f"Refusing filesystem root as PLUGIN_DATA: {resolved}")
    try:
        home_resolved = Path.home().resolve()
        if resolved == home_resolved:
            raise ValueError(f"Refusing user home root as PLUGIN_DATA: {resolved}")
    except OSError:
        pass

    plugin_root = resolve_plugin_root()
    if _is_within_root(resolved, plugin_root):
        raise ValueError(f"Refusing PLUGIN_DATA inside plugin source tree: {resolved}")

    for ws_raw in workspace_roots:
        if not ws_raw:
            continue
        try:
            ws_resolved = Path(ws_raw).expanduser().resolve()
        except OSError:
            continue
        if _is_within_root(resolved, ws_resolved):
            raise ValueError(f"Refusing PLUGIN_DATA inside active workspace ({ws_resolved}): {resolved}")

    if resolved.exists():
        try:
            st = os.lstat(resolved)
        except OSError as exc:
            raise ValueError(f"Unable to stat PLUGIN_DATA directory {resolved}: {exc}") from exc
        if not stat.S_ISDIR(st.st_mode):
            raise ValueError(f"PLUGIN_DATA path is not a directory: {resolved}")
        if (resolved / ".git").exists():
            raise ValueError(f"Refusing Git repository root as PLUGIN_DATA: {resolved}")

        try:
            with os.scandir(resolved) as it:
                dir_entries = list(it)
        except OSError as exc:
            raise ValueError(f"Unable to inspect PLUGIN_DATA directory {resolved}: {exc}") from exc

        for dent in dir_entries:
            if (
                dent.name != ANCHOR_FILENAME
                and (
                    dent.name in MANAGED_TOP_LEVEL_NAMES
                    or _TOP_LEVEL_MANAGED_TMP_RE.match(dent.name)
                )
                and dent.is_symlink()
            ):
                raise ValueError(
                    f"Refusing symlinked managed entry inside PLUGIN_DATA: {resolved / dent.name}"
                )

        if require_managed_if_nonempty:
            entries = [d.name for d in dir_entries]
            if entries and not _is_Owned_regular_file(resolved / MARKER_FILENAME):
                if not _is_inflight_marker_bootstrap_only(entries):
                    sample = ", ".join(sorted(entries)[:3])
                    raise ValueError(
                        f"Refusing to operate on non-empty unmarked directory {resolved} "
                        f"without {MARKER_FILENAME} (found entries: {sample})"
                    )
    return resolved


def iter_managed_data_paths(data_dir: Path) -> tuple[list[Path], list[Path]]:
    """Return (managed_dirs, managed_files) under a validated data_dir without touching foreign files."""
    resolved = validate_data_dir_safety(data_dir, require_managed_if_nonempty=True)
    if not resolved.exists():
        return [], []

    managed_dirs: list[Path] = [resolved]
    managed_files: list[Path] = []

    for top_file in (
        MARKER_FILENAME,
        ANCHOR_FILENAME,
        INDEX_DIRTY_FILENAME,
        "index.json",
        ".global.lock",
    ):
        cand = resolved / top_file
        if cand.exists() and not cand.is_symlink() and cand.is_file():
            managed_files.append(cand)

    try:
        for entry in resolved.iterdir():
            if (
                not entry.is_symlink()
                and entry.is_file()
                and _TOP_LEVEL_MANAGED_TMP_RE.match(entry.name)
            ):
                managed_files.append(entry)
    except OSError:
        pass

    mon_dir = resolved / "monitors"
    if mon_dir.exists() and not mon_dir.is_symlink() and mon_dir.is_dir():
        managed_dirs.append(mon_dir)
        try:
            for mf in mon_dir.iterdir():
                if mf.is_symlink() or not mf.is_file():
                    continue
                if (
                    _MANAGED_SUBDIR_TMP_RE.match(mf.name)
                    or _MONITOR_LOCK_RE.match(mf.name)
                    or (mf.name.endswith(".json") and is_managed_monitor_file(mf))
                ):
                    managed_files.append(mf)
        except OSError:
            pass

    ws_root = resolved / "workspaces"
    if ws_root.exists() and not ws_root.is_symlink() and ws_root.is_dir():
        managed_dirs.append(ws_root)
        try:
            ws_entries = sorted(
                p for p in ws_root.iterdir() if not p.is_symlink() and p.is_dir()
            )
        except OSError:
            ws_entries = []
        for ws_dir in ws_entries:
            managed_dirs.append(ws_dir)
            for ws_fname in (".lock", "workspace.json"):
                wf = ws_dir / ws_fname
                if wf.exists() and not wf.is_symlink() and wf.is_file():
                    managed_files.append(wf)
            try:
                for wf in ws_dir.iterdir():
                    if (
                        not wf.is_symlink()
                        and wf.is_file()
                        and _MANAGED_SUBDIR_TMP_RE.match(wf.name)
                    ):
                        managed_files.append(wf)
            except OSError:
                pass

            pkt_dir = ws_dir / "packets"
            if pkt_dir.exists() and not pkt_dir.is_symlink() and pkt_dir.is_dir():
                managed_dirs.append(pkt_dir)
                try:
                    for pf in pkt_dir.iterdir():
                        if pf.is_symlink() or not pf.is_file():
                            continue
                        if (
                            (
                                pf.name.startswith("hf-")
                                and (
                                    pf.suffix in (".json", ".md")
                                    or pf.name.endswith(".json.corrupt")
                                )
                            )
                            or _MANAGED_SUBDIR_TMP_RE.match(pf.name)
                        ):
                            managed_files.append(pf)
                except OSError:
                    pass

    return managed_dirs, managed_files


def iter_managed_temp_files(data_dir: Path) -> list[Path]:
    """Return only atomic-write *.tmp files inside managed plugin directories."""
    _, managed_files = iter_managed_data_paths(data_dir)
    return [p for p in managed_files if p.name.endswith(".tmp") and p.name.startswith(".")]


def ensure_secure_dir(
    path: Path,
    *,
    workspace_roots: Sequence[str | Path] = (),
) -> Path:
    """Create a 0700 plugin root directory and ensure its ownership marker file exists."""
    resolved = validate_data_dir_safety(
        path,
        workspace_roots=workspace_roots,
        require_managed_if_nonempty=True,
    )
    _mkdir_private(resolved)
    marker = resolved / MARKER_FILENAME
    if not marker.exists():
        atomic_write_text(marker, "codex-context-handoff-data-root\n")
    else:
        _chmod_if_posix(marker, 0o600)
    return resolved


def ensure_private_subdir(path: Path, *, root_dir: Path | None = None) -> Path:
    """Create a 0700 internal subdirectory without placing a root marker inside it."""
    checked = verify_managed_subpath(root_dir, path) if root_dir is not None else path
    return _mkdir_private(checked)


def atomic_write_text(target: Path, content: str, *, fsync: bool = True) -> None:
    """Atomically write UTF-8 text via a same-directory 0600 temporary file."""
    if target.is_symlink():
        raise ValueError(f"Refusing atomic write to symlinked file: {target}")
    parent = target.parent
    if parent.is_symlink():
        raise ValueError(f"Refusing atomic write inside symlinked directory: {parent}")
    _mkdir_private(parent)
    flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_NOFOLLOW", 0)
    fd = -1
    tmp_path: Path | None = None
    for _ in range(16):
        cand = parent / f".{target.name}.{os.urandom(6).hex()}.tmp"
        try:
            fd = os.open(str(cand), flags, 0o600)
            tmp_path = cand
            break
        except FileExistsError:
            continue
    if fd < 0 or tmp_path is None:
        raise OSError(f"Unable to allocate atomic temp file in {parent}")

    try:
        _chmod_if_posix(tmp_path, 0o600)
        with os.fdopen(fd, "w", encoding="utf-8", newline="\n") as handle:
            handle.write(content)
            handle.flush()
            if fsync:
                os.fsync(handle.fileno())

        delays = (0.004, 0.008, 0.015, 0.025, 0.04)
        for idx, delay in enumerate((*delays, None)):
            try:
                os.replace(str(tmp_path), str(target))
                break
            except PermissionError:
                if os.name != "nt" or delay is None or idx >= len(delays):
                    raise
                time.sleep(delay)
        _chmod_if_posix(target, 0o600)
    except BaseException:
        try:
            tmp_path.unlink(missing_ok=True)
        except OSError:
            pass
        raise


def _strip_win_extended_prefix(raw: str) -> str:
    if raw.startswith("\\\\?\\UNC\\"):
        return "\\\\" + raw[8:]
    if raw.startswith("\\\\?\\"):
        return raw[4:]
    return raw


def _is_within_root(candidate: Path, forbidden_root: Path) -> bool:
    try:
        candidate.relative_to(forbidden_root)
        return True
    except ValueError:
        return False


def _is_Owned_regular_file(path: Path) -> bool:
    try:
        st = os.lstat(path)
    except OSError:
        return False
    if not stat.S_ISREG(st.st_mode):
        return False
    if os.name != "nt" and hasattr(os, "getuid") and st.st_uid != os.getuid():
        return False
    return True


def _sync_anchor_file(
    default_dir: Path,
    resolved_target: Path,
    *,
    workspace_roots: Sequence[str | Path] = (),
) -> None:
    ensure_secure_dir(resolved_target, workspace_roots=workspace_roots)
    try:
        validate_data_dir_safety(
            default_dir,
            workspace_roots=workspace_roots,
            require_managed_if_nonempty=True,
        )
    except ValueError:
        # Never write anchor inside an active workspace or unsafe CODEX_HOME
        return
    anchor_file = default_dir / ANCHOR_FILENAME
    plugin_key = str(resolve_plugin_root())

    existing: dict[str, object] = {}
    if _is_Owned_regular_file(anchor_file):
        try:
            loaded = json.loads(anchor_file.read_text(encoding="utf-8"))
            if isinstance(loaded, dict):
                existing = loaded
        except (OSError, ValueError):
            existing = {}

    by_root_raw = existing.get("by_plugin_root")
    by_root: dict[str, str] = (
        {str(k): str(v) for k, v in by_root_raw.items() if isinstance(k, str) and isinstance(v, str)}
        if isinstance(by_root_raw, dict)
        else {}
    )

    if resolved_target == default_dir:
        by_root.pop(plugin_key, None)
        if not by_root:
            try:
                if anchor_file.exists() or anchor_file.is_symlink():
                    anchor_file.unlink()
            except OSError:
                pass
            return
        default_val = next(iter(by_root.values()))
        payload = {"by_plugin_root": by_root, "default": default_val}
        ensure_secure_dir(default_dir, workspace_roots=workspace_roots)
        atomic_write_text(anchor_file, json.dumps(payload, indent=2, sort_keys=True) + "\n")
        return

    target_str = str(resolved_target)
    if by_root.get(plugin_key) == target_str and existing.get("default") == target_str:
        return
    by_root[plugin_key] = target_str
    payload = {"by_plugin_root": by_root, "default": target_str}
    ensure_secure_dir(default_dir, workspace_roots=workspace_roots)
    atomic_write_text(anchor_file, json.dumps(payload, indent=2, sort_keys=True) + "\n")


def _read_valid_anchor(
    anchor_file: Path,
    *,
    current_canonical_root: str | None = None,
) -> Path | None:
    if not _is_Owned_regular_file(anchor_file):
        return None
    try:
        data = json.loads(anchor_file.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return None
    if not isinstance(data, dict):
        return None

    plugin_key = str(resolve_plugin_root())
    by_root = data.get("by_plugin_root")
    raw_candidate: str | None = None
    if isinstance(by_root, dict) and isinstance(by_root.get(plugin_key), str):
        raw_candidate = by_root[plugin_key]
    elif isinstance(data.get("default"), str):
        raw_candidate = data["default"]
    if not raw_candidate:
        return None

    try:
        candidate = Path(raw_candidate).expanduser().resolve()
        st = os.stat(candidate)
    except OSError:
        return None
    if not stat.S_ISDIR(st.st_mode):
        return None
    if os.name != "nt" and hasattr(os, "getuid") and st.st_uid != os.getuid():
        return None
    if not _is_Owned_regular_file(candidate / MARKER_FILENAME):
        return None

    if current_canonical_root:
        try:
            ws_root = Path(current_canonical_root).expanduser().resolve()
            if _is_within_root(candidate, ws_root):
                return None
        except OSError:
            pass
    return candidate


def resolve_raw_data_dir_candidate(env: Mapping[str, str] | None = None) -> Path:
    """Return unvalidated candidate data_dir path for read-only diagnostics (`doctor`)."""
    environ = os.environ if env is None else env
    explicit = environ.get("CODEX_HANDOFF_HOME", "").strip()
    if explicit:
        return Path(explicit).expanduser().resolve()
    for var_name in ("PLUGIN_DATA", "CLAUDE_PLUGIN_DATA", "CODEX_PLUGIN_DATA"):
        val = environ.get(var_name, "").strip()
        if val:
            return Path(val).expanduser().resolve()
    codex_home = resolve_codex_home(environ)
    default_dir = (codex_home / "plugins" / "data" / PLUGIN_NAME).resolve()
    anchored = _read_valid_anchor(default_dir / ANCHOR_FILENAME)
    return anchored if anchored is not None else default_dir


def resolve_data_dir(
    env: Mapping[str, str] | None = None,
    *,
    sync_anchor: bool = False,
    current_canonical_root: str | None = None,
) -> Path:
    environ = os.environ if env is None else env
    ws_roots = [current_canonical_root] if current_canonical_root else ()
    codex_home = resolve_codex_home(environ)
    default_dir = (codex_home / "plugins" / "data" / PLUGIN_NAME).resolve()

    explicit = environ.get("CODEX_HANDOFF_HOME", "").strip()
    if explicit:
        resolved_explicit = validate_data_dir_safety(
            Path(explicit),
            workspace_roots=ws_roots,
            require_managed_if_nonempty=True,
        )
        if sync_anchor:
            ensure_secure_dir(resolved_explicit, workspace_roots=ws_roots)
        return resolved_explicit

    for var_name in ("PLUGIN_DATA", "CLAUDE_PLUGIN_DATA", "CODEX_PLUGIN_DATA"):
        val = environ.get(var_name, "").strip()
        if val:
            resolved = validate_data_dir_safety(
                Path(val),
                workspace_roots=ws_roots,
                require_managed_if_nonempty=True,
            )
            if sync_anchor:
                _sync_anchor_file(default_dir, resolved, workspace_roots=ws_roots)
            return resolved

    anchored = _read_valid_anchor(
        default_dir / ANCHOR_FILENAME,
        current_canonical_root=current_canonical_root,
    )
    if anchored is not None:
        return anchored
    return validate_data_dir_safety(
        default_dir,
        workspace_roots=ws_roots,
        require_managed_if_nonempty=True,
    )


def _is_case_insensitive_dir(path: Path) -> bool:
    if os.name == "nt":
        return True
    if sys.platform != "darwin":
        return False
    for cand in (path, *path.parents):
        name = cand.name
        if not name:
            continue
        swapped = name.swapcase()
        if swapped == name:
            continue
        probe = cand.parent / swapped
        try:
            return probe.exists() and os.path.samefile(cand, probe)
        except OSError:
            return False
    return False


def _normalize_fs_key(canonical: Path, exists: bool) -> str:
    cleaned = _strip_win_extended_prefix(str(canonical)).replace("\\", "/")
    if len(cleaned) > 1 and cleaned.endswith("/"):
        cleaned = cleaned.rstrip("/")
    if os.name == "nt":
        return cleaned.casefold()
    if exists and _is_case_insensitive_dir(canonical):
        return cleaned.casefold()
    return cleaned


def resolve_canonical_workspace_root(cwd: str | Path) -> tuple[str, bool]:
    raw_str = _strip_win_extended_prefix(str(cwd))
    expanded = Path(os.path.expanduser(raw_str))
    try:
        exists = expanded.exists()
    except OSError:
        exists = False

    if exists:
        try:
            resolved = expanded.resolve()
        except OSError:
            resolved = Path(os.path.abspath(str(expanded)))
        canonical = resolved
        for candidate in (resolved, *resolved.parents):
            try:
                if (candidate / ".git").exists():
                    canonical = candidate
                    break
            except OSError:
                continue
    else:
        abs_expanded = Path(os.path.abspath(str(expanded)))
        existing_anc: Path | None = None
        for anc in abs_expanded.parents:
            try:
                if anc.exists():
                    existing_anc = anc
                    break
            except OSError:
                continue
        if existing_anc is not None:
            try:
                anc_resolved = existing_anc.resolve()
                rel_tail = abs_expanded.relative_to(existing_anc)
                resolved_missing = anc_resolved.joinpath(*rel_tail.parts)
            except (OSError, ValueError):
                anc_resolved = existing_anc
                resolved_missing = abs_expanded
            canonical = resolved_missing
            for candidate in (anc_resolved, *anc_resolved.parents):
                try:
                    if (candidate / ".git").exists():
                        canonical = candidate
                        break
                except OSError:
                    continue
        else:
            canonical = abs_expanded

    return _strip_win_extended_prefix(str(canonical)), exists


def resolve_workspace_identity(cwd: str | Path) -> WorkspaceIdentity:
    import hashlib

    canonical_str, exists = resolve_canonical_workspace_root(cwd)
    canonical_path = Path(canonical_str)
    try:
        canonical_exists = exists or canonical_path.exists()
    except OSError:
        canonical_exists = exists
    normalized_key = _normalize_fs_key(canonical_path, canonical_exists)
    base_name = Path(canonical_str).name or "workspace"
    slug = re.sub(r"[^a-z0-9]+", "-", base_name.lower()).strip("-")[:32] or "workspace"
    digest = hashlib.sha256(normalized_key.encode("utf-8")).hexdigest()[:12]
    workspace_id = f"{slug}-{digest}"
    return WorkspaceIdentity(
        canonical_root=canonical_str,
        normalized_key=normalized_key,
        workspace_id=workspace_id,
        exists=exists,
    )

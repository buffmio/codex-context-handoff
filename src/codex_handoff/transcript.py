"""Codex session JSONL binding, incremental monitor analysis, and redacted anchor extraction."""

from __future__ import annotations

from collections import deque
import hashlib
import json
import os
import re
from pathlib import Path

from codex_handoff.paths import resolve_codex_home
from codex_handoff.redact import redact_secrets, sanitize_untrusted_meta

TYPE_CHECKING = False
if TYPE_CHECKING:
    from typing import Any, Literal, Mapping
    SessionIdSource = Literal["arg", "env", "inferred", "none"]
else:
    SessionIdSource = str
    Mapping = dict

_KNOWN_CONTEXT_WINDOWS: tuple[tuple[str, int], ...] = (
    ("gpt-5-codex", 272_000),
    ("gpt-5", 272_000),
    ("gpt-4.1", 1_000_000),
    ("o3", 200_000),
    ("o4-mini", 200_000),
    ("codex-mini", 200_000),
)
_DEFAULT_CONTEXT_WINDOW = 200_000
_WARN_RATIO = 0.75
_CRITICAL_RATIO = 0.88
_WARN_NET_BYTES = 350_000
_CRITICAL_NET_BYTES = 450_000
_COOLDOWN_TURNS = 5
_MATURITY_TURNS = 8
_MATURITY_RATIO = 0.35

_BENIGN_EXIT_1_BINARIES = frozenset({"rg", "grep", "egrep", "fgrep", "diff", "test", "["})


class SessionBinding:
    __slots__ = ("session_id", "session_id_source", "transcript_path")

    def __init__(
        self,
        session_id: str | None,
        session_id_source: SessionIdSource,
        transcript_path: Path | None,
    ) -> None:
        self.session_id = session_id
        self.session_id_source = session_id_source
        self.transcript_path = transcript_path


def _match_rollout_ordinal(filename: str, session_id: str) -> int | None:
    m = re.match(rf"^(?:.*-)?{re.escape(session_id)}(?:_(\d+))?\.jsonl$", filename)
    if not m:
        return None
    return int(m.group(1)) if m.group(1) is not None else 0


def _any_rollout_ordinal(filename: str) -> int:
    m = re.search(r"_(\d+)\.jsonl$", filename)
    return int(m.group(1)) if m else 0


def _find_transcript_by_id(sessions_dir: Path, session_id: str) -> Path | None:
    if not session_id or not sessions_dir.is_dir():
        return None
    matches: list[tuple[float, int, Path]] = []
    try:
        for candidate in sessions_dir.rglob("*.jsonl"):
            ordinal = _match_rollout_ordinal(candidate.name, session_id)
            if ordinal is not None:
                mtime = candidate.stat().st_mtime if candidate.exists() else 0.0
                matches.append((mtime, ordinal, candidate))
    except OSError:
        return None
    if not matches:
        return None
    matches.sort(key=lambda item: (item[1], item[0]), reverse=True)
    return matches[0][2].resolve()


def _read_first_json_obj(path: Path) -> dict[str, Any] | None:
    try:
        with path.open("rb") as fh:
            first = fh.readline(65536)
        if not first:
            return None
        obj = json.loads(first.decode("utf-8", errors="replace"))
        return obj if isinstance(obj, dict) else None
    except (OSError, ValueError):
        return None


def resolve_session_binding(
    cwd: str | Path,
    *,
    explicit_session_id: str | None = None,
    explicit_transcript_path: str | Path | None = None,
    env: Mapping[str, str] | None = None,
) -> SessionBinding:
    environ = os.environ if env is None else env
    codex_home = resolve_codex_home(environ)
    sessions_dir = codex_home / "sessions"

    t_path: Path | None = None
    if explicit_transcript_path:
        cand = Path(explicit_transcript_path).expanduser()
        if cand.is_file():
            t_path = cand.resolve()

    if explicit_session_id and explicit_session_id.strip():
        sid = explicit_session_id.strip()
        if t_path is None:
            t_path = _find_transcript_by_id(sessions_dir, sid)
        return SessionBinding(session_id=sid, session_id_source="arg", transcript_path=t_path)

    for key in ("CODEX_THREAD_ID", "CODEX_SESSION_ID"):
        val = environ.get(key, "").strip()
        if val:
            if t_path is None:
                t_path = _find_transcript_by_id(sessions_dir, val)
            return SessionBinding(session_id=val, session_id_source="env", transcript_path=t_path)

    if t_path is not None:
        first = _read_first_json_obj(t_path)
        sid_from_meta = None
        if first and isinstance(first.get("payload"), dict):
            raw_id = first["payload"].get("id")
            if isinstance(raw_id, str) and raw_id.strip():
                sid_from_meta = raw_id.strip()
        return SessionBinding(
            session_id=sid_from_meta,
            session_id_source="inferred" if sid_from_meta else "none",
            transcript_path=t_path,
        )

    # Secondary safe scan: refuse to guess if 0 or >= 2 matching transcripts exist for cwd
    if not sessions_dir.is_dir():
        return SessionBinding(None, "none", None)

    try:
        target_cwd = Path(cwd).expanduser().resolve()
    except OSError:
        return SessionBinding(None, "none", None)

    candidates_by_sid: dict[str, Path] = {}
    try:
        all_logs = sorted(
            sessions_dir.rglob("*.jsonl"),
            key=lambda p: (
                p.stat().st_mtime if p.exists() else 0.0,
                _any_rollout_ordinal(p.name),
            ),
            reverse=True,
        )[:60]
    except OSError:
        return SessionBinding(None, "none", None)

    for log_path in all_logs:
        first = _read_first_json_obj(log_path)
        if not first:
            continue
        payload = first.get("payload") if isinstance(first.get("payload"), dict) else first
        if not isinstance(payload, dict):
            continue
        meta_cwd = payload.get("cwd")
        if not isinstance(meta_cwd, str) or not meta_cwd.strip():
            continue
        try:
            resolved_meta_cwd = Path(meta_cwd).expanduser().resolve()
        except OSError:
            continue
        if resolved_meta_cwd == target_cwd:
            raw_id = payload.get("id") or payload.get("session_id")
            sid = (
                str(raw_id).strip()
                if isinstance(raw_id, str) and raw_id.strip()
                else re.sub(r"_\d+$", "", log_path.stem)
            )
            if sid not in candidates_by_sid:
                candidates_by_sid[sid] = log_path.resolve()
                if len(candidates_by_sid) >= 2:
                    return SessionBinding(None, "none", None)
            elif _any_rollout_ordinal(log_path.name) > _any_rollout_ordinal(
                candidates_by_sid[sid].name
            ):
                candidates_by_sid[sid] = log_path.resolve()

    if len(candidates_by_sid) == 1:
        sid, matched_path = next(iter(candidates_by_sid.items()))
        return SessionBinding(session_id=sid, session_id_source="inferred", transcript_path=matched_path)
    return SessionBinding(None, "none", None)


def _stream_complete_jsonl_events(
    transcript_path: Path,
    start_offset: int = 0,
    out_offset: list[int] | None = None,
):
    try:
        file_size = transcript_path.stat().st_size
    except OSError:
        if out_offset is not None:
            out_offset[:] = [start_offset]
        return

    offset = 0 if file_size < start_offset or start_offset < 0 else start_offset
    cur_offset = offset
    if out_offset is not None:
        out_offset[:] = [cur_offset]
    try:
        with transcript_path.open("rb") as fh:
            fh.seek(offset)
            while True:
                raw_line = fh.readline()
                if not raw_line or not raw_line.endswith(b"\n"):
                    break
                cur_offset += len(raw_line)
                if out_offset is not None:
                    out_offset[0] = cur_offset
                stripped = raw_line.strip()
                if not stripped:
                    continue
                try:
                    parsed = json.loads(stripped.decode("utf-8", errors="replace"))
                except ValueError:
                    continue
                if isinstance(parsed, dict):
                    yield parsed
    except OSError:
        return


def _iter_complete_jsonl_events(
    transcript_path: Path,
    start_offset: int = 0,
) -> tuple[list[dict[str, Any]], int]:
    off_box = [start_offset]
    events = list(_stream_complete_jsonl_events(transcript_path, start_offset, off_box))
    return events, off_box[0]


_SYNTHETIC_USER_PREFIXES = (
    "<environment_context>",
    "<permissions instructions>",
    "<user_instructions>",
    "<collaboration_mode>",
    "<skills_instructions>",
    "<system_instruction>",
)
_SHELL_WRAPPER_NAMES = frozenset({"bash", "sh", "zsh", "dash", "ksh"})


def _is_synthetic_context_blob(text: str) -> bool:
    stripped = text.lstrip()
    return any(stripped.startswith(prefix) for prefix in _SYNTHETIC_USER_PREFIXES)


def _prog_stem(raw_token: str) -> str:
    cleaned = raw_token.strip().strip("'\"")
    base = re.split(r"[\\/]", cleaned)[-1].lower()
    for sfx in (".exe", ".cmd", ".bat"):
        if base.endswith(sfx) and len(base) > len(sfx):
            return base[: -len(sfx)]
    return base


def _split_cmd_tokens(command: str) -> list[str]:
    import shlex

    s = command.strip()
    if not s:
        return []
    use_posix = os.name != "nt" and not bool(re.search(r"[A-Za-z]:\\", s))
    try:
        tokens = shlex.split(s, posix=use_posix)
    except ValueError:
        tokens = s.split()
    return [t.strip("'\"") for t in tokens if t.strip("'\"")]


def _unwrap_command_raw(cmd_raw: Any) -> str:
    if isinstance(cmd_raw, list):
        strs = [str(x) for x in cmd_raw]
        if (
            len(strs) >= 3
            and _prog_stem(strs[0]) in _SHELL_WRAPPER_NAMES
            and strs[1] in ("-c", "-lc")
        ):
            return strs[2].strip()
        return " ".join(strs).strip()
    if isinstance(cmd_raw, str):
        s = cmd_raw.strip()
        parts = _split_cmd_tokens(s)
        if (
            len(parts) >= 3
            and _prog_stem(parts[0]) in _SHELL_WRAPPER_NAMES
            and parts[1] in ("-c", "-lc")
        ):
            return parts[2].strip()
        return s
    return ""


def _extract_user_message_with_channel(ev: Mapping[str, Any]) -> tuple[str, str] | None:
    ev_type = ev.get("type")
    if ev_type == "user_message" and isinstance(ev.get("message"), str):
        msg = ev["message"].strip()
        return None if (not msg or _is_synthetic_context_blob(msg)) else (msg, "event_msg")
    if ev_type == "event_msg" and isinstance(ev.get("payload"), dict):
        pl = ev["payload"]
        if pl.get("type") == "user_message" and isinstance(pl.get("message"), str):
            msg = pl["message"].strip()
            return None if (not msg or _is_synthetic_context_blob(msg)) else (msg, "event_msg")
    if ev_type == "response_item" and isinstance(ev.get("payload"), dict):
        pl = ev["payload"]
        if pl.get("role") == "user" and isinstance(pl.get("content"), list):
            parts = [
                c.get("text", "")
                for c in pl["content"]
                if isinstance(c, dict) and isinstance(c.get("text"), str)
            ]
            joined = " ".join(p.strip() for p in parts if p.strip())
            if not joined or _is_synthetic_context_blob(joined):
                return None
            return (joined, "response_item")
    return None


def _extract_user_message(ev: Mapping[str, Any]) -> str | None:
    res = _extract_user_message_with_channel(ev)
    return res[0] if res is not None else None


def _hash_user_mirror(msg: str) -> str:
    norm = re.sub(r"\s+", " ", msg).strip()
    return "sha256:" + hashlib.sha256(norm.encode("utf-8")).hexdigest()[:16]


def _extract_assistant_message(ev: Mapping[str, Any]) -> str | None:
    ev_type = ev.get("type")
    if ev_type in ("agent_message", "assistant_message") and isinstance(ev.get("message"), str):
        return ev["message"].strip()
    if ev_type == "event_msg" and isinstance(ev.get("payload"), Mapping):
        pl = ev["payload"]
        if pl.get("type") == "agent_message" and isinstance(pl.get("message"), str):
            return pl["message"].strip()
    if ev_type == "response_item" and isinstance(ev.get("payload"), Mapping):
        pl = ev["payload"]
        if pl.get("role") == "assistant" and isinstance(pl.get("content"), list):
            parts = [
                c.get("text", "")
                for c in pl["content"]
                if isinstance(c, Mapping) and isinstance(c.get("text"), str)
            ]
            joined = " ".join(p.strip() for p in parts if p.strip())
            return joined or None
    return None


def _extract_patch_paths(changes: Any) -> list[str]:
    paths: list[str] = []
    if isinstance(changes, Mapping):
        for k in changes.keys():
            if isinstance(k, str) and k.strip():
                paths.append(k.strip())
    elif isinstance(changes, list):
        for entry in changes:
            if isinstance(entry, str) and entry.strip():
                paths.append(entry.strip())
            elif isinstance(entry, Mapping) and isinstance(entry.get("path"), str) and entry["path"].strip():
                paths.append(entry["path"].strip())
    return paths


def _extract_patch_event(ev: Mapping[str, Any]) -> tuple[list[str], bool] | None:
    ev_type = ev.get("type")
    payload = ev.get("payload") if isinstance(ev.get("payload"), Mapping) else ev
    if not isinstance(payload, Mapping):
        return None
    if ev_type == "patch_apply_end" or payload.get("type") == "patch_apply_end":
        paths = _extract_patch_paths(payload.get("changes"))
        if isinstance(payload.get("success"), bool):
            ok = bool(payload["success"])
        else:
            status = str(payload.get("status") or "completed").lower()
            ok = status not in ("failed", "declined", "error", "aborted")
        return paths, ok
    if (
        payload.get("type") in ("item_completed", "item.completed")
        and isinstance(payload.get("item"), Mapping)
        and payload["item"].get("type") in ("FileChange", "file_change")
    ):
        item = payload["item"]
        paths = _extract_patch_paths(item.get("changes"))
        status = str(item.get("status") or "completed").lower()
        ok = status not in ("failed", "declined", "error", "aborted")
        return paths, ok
    return None


def _extract_command_event(ev: Mapping[str, Any]) -> tuple[str, int | None, bool] | None:
    """Return (command_str, exit_code, is_hard_tool_error) if event represents command/tool execution."""
    patch_ev = _extract_patch_event(ev)
    if patch_ev is not None:
        p_paths, p_ok = patch_ev
        suffix = (" " + " ".join(p_paths[:5])) if p_paths else ""
        return f"apply_patch{suffix}", (0 if p_ok else 1), (not p_ok)

    ev_type = ev.get("type")
    payload = ev.get("payload") if isinstance(ev.get("payload"), Mapping) else ev

    # Codex 0.177+ event_msg -> payload.type == "item_completed" -> item.type == "CommandExecution"
    if (
        isinstance(payload, Mapping)
        and payload.get("type") in ("item_completed", "item.completed")
        and isinstance(payload.get("item"), Mapping)
    ):
        item = payload["item"]
        if item.get("type") in ("CommandExecution", "command_execution"):
            cmd_str = _unwrap_command_raw(item.get("command"))
            if not cmd_str and isinstance(item.get("parsed_cmd"), list):
                first_parsed = item["parsed_cmd"][0] if item["parsed_cmd"] else None
                if isinstance(first_parsed, Mapping) and isinstance(first_parsed.get("cmd"), str):
                    cmd_str = first_parsed["cmd"].strip()
            exit_code = item.get("exit_code")
            rc = int(exit_code) if isinstance(exit_code, int) else None
            status = str(item.get("status") or "").lower()
            hard_err = bool(
                item.get("timed_out")
                or item.get("sandbox_denied")
                or status in ("declined", "timed_out", "sandbox_error")
            )
            return cmd_str, rc, hard_err

    if ev_type in ("command_execution", "exec_command_end") or (
        isinstance(payload, Mapping) and payload.get("type") in ("command_execution", "exec_command_end")
    ):
        cmd_str = _unwrap_command_raw(payload.get("command"))
        exit_code = payload.get("exit_code")
        rc = int(exit_code) if isinstance(exit_code, int) else None
        hard_err = bool(payload.get("timed_out") or payload.get("sandbox_denied"))
        return cmd_str, rc, hard_err

    if ev_type == "tool_error" or (isinstance(payload, Mapping) and payload.get("type") == "tool_error"):
        tool_name = str(payload.get("tool") or "tool")
        return tool_name, 1, True

    return None


def _is_benign_probe_exit_1(command: str, exit_code: int | None) -> bool:
    if exit_code != 1 or not command:
        return False
    parts = _split_cmd_tokens(command)
    if not parts:
        return False
    prog = _prog_stem(parts[0])
    if prog in _BENIGN_EXIT_1_BINARIES:
        return True
    if prog == "git" and len(parts) >= 2 and parts[1] == "diff":
        return True
    return False


def has_user_message_since(
    transcript_path: Path | None,
    *,
    start_offset: int = 0,
) -> bool:
    if transcript_path is None or not transcript_path.is_file():
        return False
    return any(
        _extract_user_message(ev) is not None
        for ev in _stream_complete_jsonl_events(transcript_path, max(0, int(start_offset)))
    )


def _extract_token_snapshot(ev: Mapping[str, Any]) -> tuple[int, int | None] | None:
    """Return (single_turn_tokens, model_context_window_or_none) using ONLY last_token_usage."""
    payload = ev.get("payload") if ev.get("type") == "event_msg" and isinstance(ev.get("payload"), Mapping) else ev
    if not isinstance(payload, Mapping) or payload.get("type") != "token_count":
        return None
    info = payload.get("info")
    if not isinstance(info, Mapping):
        return None
    last_usage = info.get("last_token_usage")
    if not isinstance(last_usage, Mapping):
        return None
    in_tok = last_usage.get("input_tokens")
    out_tok = last_usage.get("output_tokens")
    if not isinstance(in_tok, int):
        return None
    total_single_turn = in_tok + (out_tok if isinstance(out_tok, int) else 0)
    win = info.get("model_context_window")
    ctx_win = int(win) if isinstance(win, int) and win > 0 else None
    return total_single_turn, ctx_win


def _resolve_context_window(
    explicit_window: int | None,
    model_name: str | None,
    codex_home: Path | None,
) -> int:
    if explicit_window and explicit_window > 0:
        return explicit_window
    if codex_home is not None:
        cfg = codex_home / "config.toml"
        if cfg.is_file():
            try:
                text = cfg.read_text(encoding="utf-8", errors="replace")
                m = re.search(r"(?m)^\s*model_context_window\s*=\s*(\d+)", text)
                if m:
                    val = int(m.group(1))
                    if val > 0:
                        return val
            except (OSError, ValueError):
                pass
    if model_name:
        low = model_name.lower()
        for prefix, limit in _KNOWN_CONTEXT_WINDOWS:
            if prefix in low:
                return limit
    return _DEFAULT_CONTEXT_WINDOW


def _hash_failed_command(cmd_str: str) -> str:
    norm = sanitize_untrusted_meta(cmd_str, max_chars=240)
    if not norm:
        return ""
    return "sha256:" + hashlib.sha256(norm.encode("utf-8")).hexdigest()[:16]


def _resolve_net_byte_thresholds(env: Mapping[str, str] | None = None) -> tuple[int, int]:
    environ = os.environ if env is None else env
    warn_b = _WARN_NET_BYTES
    crit_b = _CRITICAL_NET_BYTES
    raw_warn = environ.get("CODEX_HANDOFF_WARN_NET_BYTES", "").strip()
    raw_crit = environ.get("CODEX_HANDOFF_CRITICAL_NET_BYTES", "").strip()
    if raw_warn.isdigit() and int(raw_warn) > 0:
        warn_b = int(raw_warn)
    if raw_crit.isdigit() and int(raw_crit) > 0:
        crit_b = int(raw_crit)
    if crit_b < warn_b:
        crit_b = warn_b
    return warn_b, crit_b


def scan_monitor_delta(
    transcript_path: Path | None,
    monitor_state: Mapping[str, Any],
    *,
    model_name: str | None = None,
    codex_home: Path | None = None,
    env: Mapping[str, str] | None = None,
) -> tuple[dict[str, Any], dict[str, Any]]:
    raw_prev_failed = str(monitor_state.get("last_failed_cmd", "") or "")
    if raw_prev_failed and not raw_prev_failed.startswith("sha256:"):
        raw_prev_failed = _hash_failed_command(raw_prev_failed)

    raw_mirror = monitor_state.get("pending_user_mirror")
    pending_mirror: list[str] | None = (
        [str(raw_mirror[0]), str(raw_mirror[1])]
        if isinstance(raw_mirror, list)
        and len(raw_mirror) == 2
        and isinstance(raw_mirror[0], str)
        and isinstance(raw_mirror[1], str)
        and str(raw_mirror[1]).startswith("sha256:")
        else None
    )

    raw_prev_tname = monitor_state.get("transcript_name")
    prev_tname = (
        raw_prev_tname.strip()
        if isinstance(raw_prev_tname, str)
        and raw_prev_tname.strip()
        and "/" not in raw_prev_tname
        and "\\" not in raw_prev_tname
        else None
    )

    state: dict[str, Any] = {
        "byte_offset": int(monitor_state.get("byte_offset", 0) or 0),
        "baseline_byte_offset": int(monitor_state.get("baseline_byte_offset", 0) or 0),
        "transcript_name": prev_tname,
        "turn_count": int(monitor_state.get("turn_count", 0) or 0),
        "consecutive_hard_failures": int(monitor_state.get("consecutive_hard_failures", 0) or 0),
        "repeated_cmd_failures": int(monitor_state.get("repeated_cmd_failures", 0) or 0),
        "last_failed_cmd": raw_prev_failed,
        "last_single_turn_tokens": monitor_state.get("last_single_turn_tokens"),
        "model_context_window": monitor_state.get("model_context_window"),
        "last_nudge_turn": monitor_state.get("last_nudge_turn"),
        "last_level": str(monitor_state.get("last_level", "normal") or "normal"),
        "pending_compact_notice": monitor_state.get("pending_compact_notice"),
        "leased_packet_id": monitor_state.get("leased_packet_id"),
        "leased_workspace_id": monitor_state.get("leased_workspace_id"),
        "last_hook_heartbeat_at": monitor_state.get("last_hook_heartbeat_at"),
        "pending_user_mirror": pending_mirror,
    }

    if transcript_path is None or not transcript_path.is_file():
        return state, {
            "level": "normal",
            "reasons": [],
            "should_nudge": False,
            "user_turns_added": 0,
            "context_ratio": 0.0,
        }

    cur_tname = transcript_path.name
    state["transcript_name"] = cur_tname
    if prev_tname is not None and prev_tname != cur_tname:
        prev_offset = 0
        state["byte_offset"] = 0
        state["baseline_byte_offset"] = 0
    else:
        prev_offset = state["byte_offset"]
        try:
            cur_file_size = transcript_path.stat().st_size
        except OSError:
            cur_file_size = prev_offset
        if cur_file_size < prev_offset:
            prev_offset = 0
            state["baseline_byte_offset"] = 0
            state["turn_count"] = 0
            state["consecutive_hard_failures"] = 0
            state["repeated_cmd_failures"] = 0
            state["last_failed_cmd"] = ""
            state["last_single_turn_tokens"] = None
            state["last_nudge_turn"] = None
            state["last_level"] = "normal"
            pending_mirror = None

    off_box = [prev_offset]
    events = _stream_complete_jsonl_events(transcript_path, prev_offset, off_box)

    user_turns_added = 0
    for ev in events:
        user_ev = _extract_user_message_with_channel(ev)
        if user_ev is not None:
            u_msg, u_chan = user_ev
            u_hash = _hash_user_mirror(u_msg)
            if (
                pending_mirror is not None
                and pending_mirror[0] != u_chan
                and pending_mirror[1] == u_hash
            ):
                pending_mirror = None
            else:
                user_turns_added += 1
                state["turn_count"] += 1
                pending_mirror = [u_chan, u_hash]
        elif _extract_assistant_message(ev) is not None:
            pending_mirror = None

        tok = _extract_token_snapshot(ev)
        if tok is not None:
            pending_mirror = None
            single_tokens, win = tok
            state["last_single_turn_tokens"] = single_tokens
            if win:
                state["model_context_window"] = win

        cmd_ev = _extract_command_event(ev)
        if cmd_ev is not None:
            pending_mirror = None
            cmd_str, rc, hard_err = cmd_ev
            if rc == 0 and not hard_err:
                state["consecutive_hard_failures"] = 0
                state["repeated_cmd_failures"] = 0
                state["last_failed_cmd"] = ""
            elif _is_benign_probe_exit_1(cmd_str, rc) and not hard_err:
                # Normal probe miss (rg/grep/diff/test exit 1) is neither success reset nor failure.
                continue
            else:
                if hard_err:
                    state["consecutive_hard_failures"] += 1
                cmd_fp = _hash_failed_command(cmd_str)
                if cmd_fp and cmd_fp == state["last_failed_cmd"]:
                    state["repeated_cmd_failures"] += 1
                else:
                    state["last_failed_cmd"] = cmd_fp
                    state["repeated_cmd_failures"] = 1

    new_offset = off_box[0]
    if new_offset < prev_offset:
        state["baseline_byte_offset"] = 0
        pending_mirror = None
    state["byte_offset"] = new_offset

    # Evaluate pressure & thrashing
    reasons: list[str] = []
    level: Literal["normal", "warn", "critical"] = "normal"
    ratio = 0.0

    last_tok = state.get("last_single_turn_tokens")
    if isinstance(last_tok, int) and last_tok > 0:
        win_limit = _resolve_context_window(
            state.get("model_context_window"),
            model_name,
            codex_home,
        )
        ratio = last_tok / float(win_limit)
        if ratio >= _CRITICAL_RATIO:
            level = "critical"
            reasons.append(f"context_window_ratio={ratio:.0%}")
        elif ratio >= _WARN_RATIO:
            level = "warn"
            reasons.append(f"context_window_ratio={ratio:.0%}")
    else:
        warn_bytes, crit_bytes = _resolve_net_byte_thresholds(env)
        net_bytes = max(0, state["byte_offset"] - state["baseline_byte_offset"])
        ratio = net_bytes / float(crit_bytes)
        if net_bytes >= crit_bytes:
            level = "critical"
            reasons.append("transcript_net_bytes_critical")
        elif net_bytes >= warn_bytes:
            level = "warn"
            reasons.append("transcript_net_bytes_warn")

    is_mature = state["turn_count"] >= _MATURITY_TURNS or ratio >= _MATURITY_RATIO
    if is_mature and (
        state["consecutive_hard_failures"] >= 3 or state["repeated_cmd_failures"] >= 4
    ):
        if level == "normal":
            level = "warn"
        reasons.append("repeated_execution_failures")

    should_nudge = False
    if level in ("warn", "critical"):
        last_nudge = state.get("last_nudge_turn")
        prev_level = state.get("last_level", "normal")
        escalated = level == "critical" and prev_level != "critical"
        cooled_down = (
            last_nudge is None
            or not isinstance(last_nudge, int)
            or (state["turn_count"] - last_nudge) >= _COOLDOWN_TURNS
        )
        if escalated or cooled_down:
            should_nudge = True
            state["last_nudge_turn"] = state["turn_count"]
            state["last_level"] = level
    elif level == "normal":
        state["last_level"] = "normal"

    state["pending_user_mirror"] = pending_mirror
    return state, {
        "level": level,
        "reasons": reasons,
        "should_nudge": should_nudge,
        "user_turns_added": user_turns_added,
        "context_ratio": ratio,
    }


_FILE_TOKEN_RE = re.compile(r"(?:^|[\s'\"])([A-Za-z0-9_./-]+\.[A-Za-z0-9]{1,8})(?:$|[\s'\":])")


_RAW_EXTRACT_SLICE_LIMIT = 8192


def extract_anchor_and_backup_context(
    transcript_path: Path | None,
    *,
    max_commands: int = 5,
    max_files: int = 15,
) -> tuple[dict[str, Any] | None, dict[str, Any]]:
    """Single-pass extraction of both transcript_anchor and backup_context with dual-channel dedup."""
    has_file = transcript_path is not None and transcript_path.is_file()
    cmd_window = max(max_commands, max_files * 3, 30)
    raw_commands: deque[tuple[str, int | None]] = deque(maxlen=cmd_window)
    raw_patch_files: deque[str] = deque(maxlen=max(max_files * 2, 1))
    first_user_prompt: str | None = None
    recent_raw_user_prompts: deque[str] = deque(maxlen=3)
    raw_last_assistant = ""
    pending_mirror: tuple[str, str] | None = None

    if has_file and transcript_path is not None:
        for ev in _stream_complete_jsonl_events(transcript_path, 0):
            user_ev = _extract_user_message_with_channel(ev)
            if user_ev is not None:
                u_msg, u_chan = user_ev
                u_hash = _hash_user_mirror(u_msg)
                if (
                    pending_mirror is not None
                    and pending_mirror[0] != u_chan
                    and pending_mirror[1] == u_hash
                ):
                    pending_mirror = None
                else:
                    sliced_u = u_msg[:_RAW_EXTRACT_SLICE_LIMIT]
                    if first_user_prompt is None:
                        first_user_prompt = sliced_u
                    recent_raw_user_prompts.append(sliced_u)
                    pending_mirror = (u_chan, u_hash)
            a = _extract_assistant_message(ev)
            if a:
                pending_mirror = None
                raw_last_assistant = a[:_RAW_EXTRACT_SLICE_LIMIT]
            if _extract_token_snapshot(ev) is not None:
                pending_mirror = None
            patch_ev = _extract_patch_event(ev)
            if patch_ev is not None and patch_ev[1]:
                for pf in patch_ev[0]:
                    raw_patch_files.append(pf[:512])
            cmd_ev = _extract_command_event(ev)
            if cmd_ev is not None:
                pending_mirror = None
                cmd_str, rc, _ = cmd_ev
                if cmd_str:
                    raw_commands.append((cmd_str[:4096], rc))

    commands: list[str] = []
    touched: list[str] = []
    seen_files: set[str] = set()
    for cmd_str, rc in raw_commands:
        redacted_cmd = sanitize_untrusted_meta(redact_secrets(cmd_str), max_chars=220)
        rc_str = f" (exit {rc})" if rc is not None else ""
        commands.append(f"{redacted_cmd}{rc_str}")
        for m in _FILE_TOKEN_RE.finditer(redacted_cmd):
            fpath = sanitize_untrusted_meta(redact_secrets(m.group(1)), max_chars=160)
            if fpath and fpath not in seen_files:
                seen_files.add(fpath)
                touched.append(fpath)
    for pf in raw_patch_files:
        clean_pf = sanitize_untrusted_meta(redact_secrets(pf), max_chars=160)
        if clean_pf and clean_pf not in seen_files:
            seen_files.add(clean_pf)
            touched.append(clean_pf)

    anchor = (
        {
            "recent_commands": commands[-max_commands:],
            "recent_touched_files": touched[-max_files:],
        }
        if has_file
        else None
    )

    initial_prompt = (
        sanitize_untrusted_meta(redact_secrets(first_user_prompt), max_chars=360)
        if first_user_prompt is not None
        else ""
    )
    recent_prompts = [
        sanitize_untrusted_meta(redact_secrets(p), max_chars=360)
        for p in recent_raw_user_prompts
    ]
    last_assistant = (
        sanitize_untrusted_meta(redact_secrets(raw_last_assistant), max_chars=420)
        if raw_last_assistant
        else ""
    )
    latest_topic = recent_prompts[-1] if recent_prompts else "自动逃生备份"
    short_topic = latest_topic[:40] + ("..." if len(latest_topic) > 40 else "")
    backup_ctx = {
        "title": f"[压缩前快照] {short_topic}",
        "initial_user_prompt": initial_prompt,
        "recent_user_prompts": recent_prompts,
        "last_assistant_excerpt": last_assistant,
        "recent_commands": commands[-max_commands:],
    }
    return anchor, backup_ctx


def extract_transcript_anchor(
    transcript_path: Path | None,
    *,
    max_commands: int = 5,
    max_files: int = 15,
) -> dict[str, Any] | None:
    anchor, _ = extract_anchor_and_backup_context(
        transcript_path,
        max_commands=max_commands,
        max_files=max_files,
    )
    return anchor


def extract_backup_context(transcript_path: Path | None) -> dict[str, Any]:
    _, backup_ctx = extract_anchor_and_backup_context(transcript_path)
    return backup_ctx

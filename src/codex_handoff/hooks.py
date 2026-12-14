"""Fail-open lifecycle Hooks engine for SessionStart, UserPromptSubmit, and PreCompact."""

from __future__ import annotations

import json
import os
import re
import time
from pathlib import Path

from codex_handoff.paths import (
    INDEX_DIRTY_FILENAME,
    MARKER_FILENAME,
    atomic_write_text,
    ensure_private_subdir,
    ensure_secure_dir,
    resolve_canonical_workspace_root,
    resolve_codex_home,
    resolve_data_dir,
    verify_managed_subpath,
)

TYPE_CHECKING = False
if TYPE_CHECKING:
    from typing import Any, Callable, Mapping
    from codex_handoff.store import HandoffStore

_HOOK_LOCK_TIMEOUT_MS = 150
_OFFICIAL_DATA_ENV_VARS = ("PLUGIN_DATA", "CLAUDE_PLUGIN_DATA", "CODEX_PLUGIN_DATA")
_SAFE_STEM_RE = re.compile(r"[^A-Za-z0-9._-]+")
_TAIL_SEEK_CHUNK = 65536


def _monitor_file_path(data_dir: Path, session_id: str) -> Path:
    cleaned = _SAFE_STEM_RE.sub("_", session_id.strip())[:120] or "unknown_session"
    return data_dir / "monitors" / f"{cleaned}.json"


def _monitor_lock_path(data_dir: Path, session_id: str) -> Path:
    cleaned = _SAFE_STEM_RE.sub("_", session_id.strip())[:120] or "unknown_session"
    return data_dir / "monitors" / f".{cleaned}.lock"


def _atomic_update_monitor(
    data_dir: Path,
    session_id: str,
    mutator: Callable[[dict[str, Any]], Mapping[str, Any]],
) -> dict[str, Any]:
    if not session_id or not session_id.strip():
        return {}
    if not (data_dir / MARKER_FILENAME).is_file():
        ensure_secure_dir(data_dir)
    from codex_handoff.lock import LockTimeoutError, file_lock

    lpath = verify_managed_subpath(data_dir, _monitor_lock_path(data_dir, session_id))
    try:
        with file_lock(lpath, timeout_ms=_HOOK_LOCK_TIMEOUT_MS, root_dir=data_dir):
            cur = _fast_read_monitor(data_dir, session_id)
            updated = dict(mutator(cur))
            _fast_write_monitor(data_dir, session_id, updated)
            return updated
    except LockTimeoutError:
        cur = _fast_read_monitor(data_dir, session_id)
        return dict(mutator(cur))


def _fast_read_monitor(data_dir: Path, session_id: str) -> dict[str, Any]:
    if not session_id or not session_id.strip():
        return {}
    try:
        mpath = verify_managed_subpath(data_dir, _monitor_file_path(data_dir, session_id))
    except ValueError:
        return {}
    if not mpath.is_file():
        return {}
    try:
        loaded = json.loads(mpath.read_text(encoding="utf-8"))
        return loaded if isinstance(loaded, dict) else {}
    except (OSError, ValueError):
        return {}


def _fast_write_monitor(data_dir: Path, session_id: str, state: Mapping[str, Any]) -> None:
    if not session_id or not session_id.strip():
        return
    if not (data_dir / MARKER_FILENAME).is_file():
        ensure_secure_dir(data_dir)
    mpath = verify_managed_subpath(data_dir, _monitor_file_path(data_dir, session_id))
    ensure_private_subdir(mpath.parent, root_dir=data_dir)
    atomic_write_text(
        mpath,
        json.dumps(dict(state), ensure_ascii=False, indent=2) + "\n",
        fsync=False,
    )


def _fast_has_any_active_packets(data_dir: Path) -> bool:
    if (data_dir / INDEX_DIRTY_FILENAME).exists():
        return True
    idx_path = data_dir / "index.json"
    if not idx_path.exists():
        return (data_dir / "workspaces").is_dir()
    try:
        parsed = json.loads(idx_path.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return True
    if not isinstance(parsed, dict):
        return True
    packets = parsed.get("packets")
    if not isinstance(packets, dict):
        return True
    for entry in packets.values():
        if not isinstance(entry, dict):
            return True
        if entry.get("status") in ("pending", "leased"):
            return True
    return False


def _fast_session_has_leased_packet(
    data_dir: Path,
    mon: Mapping[str, Any],
    session_id: str,
) -> bool:
    if mon.get("leased_packet_id") and mon.get("leased_workspace_id"):
        return True
    if (data_dir / INDEX_DIRTY_FILENAME).exists():
        return True
    idx_path = data_dir / "index.json"
    if not idx_path.is_file():
        return False
    try:
        idx = json.loads(idx_path.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return False
    pmap = idx.get("packets") if isinstance(idx, dict) else None
    if not isinstance(pmap, dict):
        return False
    for entry in pmap.values():
        if (
            isinstance(entry, dict)
            and entry.get("status") == "leased"
            and entry.get("leased_by_session") == session_id
        ):
            return True
    return False


def _make_store(data_dir: Path, environ: Mapping[str, str]) -> HandoffStore:
    from codex_handoff.store import HandoffStore

    return HandoffStore(data_dir, lock_timeout_ms=_HOOK_LOCK_TIMEOUT_MS, env=environ)


def _emit_hook_output(event_name: str, additional_context: str) -> str:
    return json.dumps(
        {
            "hookSpecificOutput": {
                "hookEventName": event_name,
                "additionalContext": additional_context,
            }
        },
        ensure_ascii=False,
    )


def _format_compact_notice(backup_id: str) -> str:
    return (
        f"[Codex Context Handoff] 原生上下文压缩已完成；压缩前完整硬事实快照已保存为 backup 包 {backup_id}。"
        f"若后续发现早期约束或未提交细节遗失，可在新会话（或当前会话）输入“接力 {backup_id}”恢复查看或升级为正式交接包。"
    )


def _format_pressure_nudge(level: str, reasons: list[str]) -> str:
    reason_desc = ", ".join(reasons) if reasons else level
    urgency = "较高" if level == "warn" else "临界"
    return (
        f"[Codex Context Handoff Advisory ({level}: {reason_desc})] "
        f"检测到当前会话上下文压力或连续试错水位处于{urgency}区间。"
        "请正常完成用户本轮请求；在回复末尾用一句简短温和的话询问用户是否需要调用 `handoff-pack` "
        "将当前已验证进展与未提交改动无损打包交接到全新会话（未经用户确认请勿中断当前任务）。"
    )


def _touch_heartbeat_best_effort(data_dir: Path, session_id: str) -> None:
    if not session_id or not session_id.strip():
        return
    now = time.time()
    try:
        if not (data_dir / MARKER_FILENAME).is_file():
            ensure_secure_dir(data_dir)
        mpath = verify_managed_subpath(data_dir, _monitor_file_path(data_dir, session_id))
        if not mpath.exists() and not mpath.is_symlink():
            if not mpath.parent.is_dir():
                ensure_private_subdir(mpath.parent, root_dir=data_dir)
            atomic_write_text(
                mpath,
                json.dumps({"last_hook_heartbeat_at": now}) + "\n",
                fsync=False,
            )
            return
        if mpath.is_file() and not mpath.is_symlink():
            try:
                loaded = json.loads(mpath.read_text(encoding="utf-8"))
                hb = loaded.get("last_hook_heartbeat_at") if isinstance(loaded, dict) else None
                if isinstance(hb, (int, float)) and 0.0 <= (now - float(hb)) < 2.0:
                    return
            except (OSError, ValueError):
                pass
        _atomic_update_monitor(
            data_dir,
            session_id,
            lambda m: {**m, "last_hook_heartbeat_at": now},
        )
    except (OSError, ValueError):
        pass


def _safe_complete_byte_offset(transcript_path: Path | None) -> int:
    if transcript_path is None or not transcript_path.is_file():
        return 0
    try:
        with transcript_path.open("rb") as fh:
            fh.seek(0, os.SEEK_END)
            end_pos = fh.tell()
            pos = end_pos
            while pos > 0:
                read_len = min(_TAIL_SEEK_CHUNK, pos)
                pos -= read_len
                fh.seek(pos, os.SEEK_SET)
                chunk = fh.read(read_len)
                nl_idx = chunk.rfind(b"\n")
                if nl_idx != -1:
                    return pos + nl_idx + 1
    except OSError:
        return 0
    return 0


def _flush_hook_text_to_stream(output_stream: Any, text: str) -> None:
    output_stream.write(text)
    if not text.endswith("\n"):
        output_stream.write("\n")
    output_stream.flush()


def _handle_session_start(
    payload: Mapping[str, Any],
    data_dir: Path,
    environ: Mapping[str, str],
    *,
    session_id: str,
    cwd: str,
    output_stream: Any = None,
) -> tuple[int, str]:
    raw_source = payload.get("source")
    source = "startup" if raw_source is None else str(raw_source).strip().lower()

    if source == "resume" or source not in ("startup", "clear", "compact"):
        _touch_heartbeat_best_effort(data_dir, session_id)
        return 0, ""

    if source == "compact":
        if not session_id:
            return 0, ""
        mon = _fast_read_monitor(data_dir, session_id)
        notice_id = mon.get("pending_compact_notice")
        if isinstance(notice_id, str) and notice_id.strip():
            bid = notice_id.strip()
            formatted_compact = _emit_hook_output("SessionStart", _format_compact_notice(bid))
            if output_stream is not None:
                try:
                    _flush_hook_text_to_stream(output_stream, formatted_compact)
                except (OSError, UnicodeError) as exc:
                    import sys

                    _touch_heartbeat_best_effort(data_dir, session_id)
                    sys.stderr.write(f"codex-handoff: SessionStart stdout flush failed: {exc}\n")
                    return 120, ""
            try:
                _atomic_update_monitor(
                    data_dir,
                    session_id,
                    lambda m: {
                        **m,
                        "pending_compact_notice": (
                            None if m.get("pending_compact_notice") == notice_id else m.get("pending_compact_notice")
                        ),
                        "last_hook_heartbeat_at": time.time(),
                    },
                )
            except (OSError, ValueError):
                pass
            return (0, "") if output_stream is not None else (0, formatted_compact)
        _touch_heartbeat_best_effort(data_dir, session_id)
        return 0, ""

    # source in ("startup", "clear")
    heartbeat_written = False
    if source == "clear" and session_id:
        mon_pre = _fast_read_monitor(data_dir, session_id)
        if _fast_session_has_leased_packet(data_dir, mon_pre, session_id):
            from codex_handoff.lock import LockTimeoutError

            try:
                _make_store(data_dir, environ).release_unconfirmed_session_leases(session_id)
            except (LockTimeoutError, OSError, ValueError):
                pass

        raw_tp = payload.get("transcript_path")
        tp: Path | None = None
        if isinstance(raw_tp, str) and raw_tp.strip():
            cand = Path(raw_tp).expanduser()
            if cand.is_file():
                tp = cand
        if tp is None:
            from codex_handoff.transcript import resolve_session_binding

            tp = resolve_session_binding(
                cwd or ".",
                explicit_session_id=session_id,
                env=environ,
            ).transcript_path
        cur_off = _safe_complete_byte_offset(tp)
        tp_name = tp.name if tp is not None else None
        try:
            _atomic_update_monitor(
                data_dir,
                session_id,
                lambda m: {
                    **m,
                    "turn_count": 0,
                    "consecutive_hard_failures": 0,
                    "repeated_cmd_failures": 0,
                    "last_failed_cmd": "",
                    "last_single_turn_tokens": None,
                    "last_nudge_turn": None,
                    "last_level": "normal",
                    "pending_user_mirror": None,
                    "leased_packet_id": None,
                    "leased_workspace_id": None,
                    "byte_offset": cur_off,
                    "baseline_byte_offset": cur_off,
                    "transcript_name": tp_name,
                    "last_hook_heartbeat_at": time.time(),
                },
            )
            heartbeat_written = True
        except (OSError, ValueError):
            pass

    if not _fast_has_any_active_packets(data_dir):
        if not heartbeat_written:
            _touch_heartbeat_best_effort(data_dir, session_id)
        return 0, ""

    if not cwd:
        if not heartbeat_written:
            _touch_heartbeat_best_effort(data_dir, session_id)
        return 0, ""
    try:
        if not Path(cwd).expanduser().exists():
            if not heartbeat_written:
                _touch_heartbeat_best_effort(data_dir, session_id)
            return 0, ""
    except OSError:
        if not heartbeat_written:
            _touch_heartbeat_best_effort(data_dir, session_id)
        return 0, ""

    store = _make_store(data_dir, environ)
    outcome = store.lease_for_session_start(
        cwd,
        session_id=session_id,
        allow_same_session=(source == "clear"),
        defer_confirmable=(output_stream is not None),
    )

    md = outcome.get("markdown")
    action = outcome.get("action")
    if action in ("leased", "notice", "cross_branch_notice") and isinstance(md, str) and md:
        formatted = _emit_hook_output("SessionStart", md)
        if output_stream is not None:
            try:
                _flush_hook_text_to_stream(output_stream, formatted)
            except (OSError, UnicodeError) as exc:
                if action == "leased":
                    pkt = outcome.get("packet") or {}
                    prior_pkt = outcome.get("prior_packet")
                    if prior_pkt is not None and pkt.get("workspace_id") and pkt.get("handoff_id"):
                        try:
                            store.rollback_unflushed_lease(
                                str(pkt["workspace_id"]),
                                str(pkt["handoff_id"]),
                                prior_pkt,
                            )
                        except Exception:
                            pass
                if not heartbeat_written:
                    _touch_heartbeat_best_effort(data_dir, session_id)
                import sys

                sys.stderr.write(f"codex-handoff: SessionStart stdout flush failed: {exc}\n")
                return 120, ""
            if action == "leased":
                pkt = outcome.get("packet") or {}
                if pkt.get("workspace_id") and pkt.get("handoff_id"):
                    store.mark_lease_flushed(
                        str(pkt["workspace_id"]),
                        str(pkt["handoff_id"]),
                        session_id,
                    )
                    heartbeat_written = True
            if not heartbeat_written:
                _touch_heartbeat_best_effort(data_dir, session_id)
            return 0, ""
        if action != "leased" and not heartbeat_written:
            _touch_heartbeat_best_effort(data_dir, session_id)
        return 0, formatted
    if not heartbeat_written:
        _touch_heartbeat_best_effort(data_dir, session_id)
    return 0, ""


def _handle_user_prompt_submit(
    payload: Mapping[str, Any],
    data_dir: Path,
    environ: Mapping[str, str],
    *,
    session_id: str,
    cwd: str,
) -> tuple[int, str]:
    if not session_id:
        return 0, ""

    mon = _fast_read_monitor(data_dir, session_id)
    if _fast_session_has_leased_packet(data_dir, mon, session_id):
        from codex_handoff.lock import LockTimeoutError

        store = _make_store(data_dir, environ)
        try:
            store.confirm_lease_on_prompt(session_id)
        except LockTimeoutError:
            pass
        mon = _fast_read_monitor(data_dir, session_id)

    context_parts: list[str] = []
    analysis: dict[str, Any] = {}
    from codex_handoff.transcript import resolve_session_binding, scan_monitor_delta

    raw_tp = payload.get("transcript_path")
    t_path: Path | None = None
    if isinstance(raw_tp, str) and raw_tp.strip():
        cand = Path(raw_tp).expanduser()
        if cand.is_file():
            t_path = cand
    if t_path is None:
        binding = resolve_session_binding(
            cwd or ".",
            explicit_session_id=session_id,
            env=environ,
        )
        t_path = binding.transcript_path

    model_name = str(payload.get("model") or "").strip() or None
    codex_home_dir = resolve_codex_home(environ)

    def _mutate_ups(cur_mon: dict[str, Any]) -> dict[str, Any]:
        nonlocal analysis
        notice_val = cur_mon.get("pending_compact_notice")
        if isinstance(notice_val, str) and notice_val.strip():
            context_parts.append(_format_compact_notice(notice_val.strip()))
            cur_mon = {**cur_mon, "pending_compact_notice": None}
        updated_m, analysis = scan_monitor_delta(
            t_path,
            cur_mon,
            model_name=model_name,
            codex_home=codex_home_dir,
            env=environ,
        )
        updated_m["last_hook_heartbeat_at"] = time.time()
        return updated_m

    try:
        _atomic_update_monitor(data_dir, session_id, _mutate_ups)
    except (OSError, ValueError):
        pass

    if analysis.get("should_nudge"):
        context_parts.append(
            _format_pressure_nudge(
                str(analysis.get("level") or "warn"),
                list(analysis.get("reasons") or []),
            )
        )

    if context_parts:
        return 0, _emit_hook_output("UserPromptSubmit", "\n\n".join(context_parts))
    return 0, ""


def _handle_pre_compact(
    payload: Mapping[str, Any],
    data_dir: Path,
    environ: Mapping[str, str],
    *,
    session_id: str,
    cwd: str,
) -> tuple[int, str]:
    if not cwd:
        return 0, ""
    try:
        if not Path(cwd).expanduser().exists():
            return 0, ""
    except OSError:
        return 0, ""

    from codex_handoff.transcript import resolve_session_binding

    raw_tp = payload.get("transcript_path")
    binding = resolve_session_binding(
        cwd,
        explicit_session_id=session_id or None,
        explicit_transcript_path=raw_tp if isinstance(raw_tp, str) and raw_tp.strip() else None,
        env=environ,
    )
    effective_sid = session_id or (binding.session_id or "precompact-session")
    t_path = binding.transcript_path
    cur_offset = _safe_complete_byte_offset(t_path)

    store = _make_store(data_dir, environ)
    backup_pkt, _ = store.create_backup(
        cwd,
        session_id=effective_sid,
        transcript_path=t_path,
        byte_offset=cur_offset,
    )

    if session_id or binding.session_id:
        sid = session_id or str(binding.session_id)
        try:
            store.update_monitor(
                sid,
                lambda m: {
                    **m,
                    "pending_compact_notice": backup_pkt["handoff_id"],
                    "last_level": "normal",
                    "consecutive_hard_failures": 0,
                    "repeated_cmd_failures": 0,
                    "last_failed_cmd": "",
                    "last_single_turn_tokens": None,
                    "pending_user_mirror": None,
                    "byte_offset": cur_offset,
                    "baseline_byte_offset": cur_offset,
                    "transcript_name": (
                        t_path.name if t_path is not None else m.get("transcript_name")
                    ),
                    "last_hook_heartbeat_at": time.time(),
                },
            )
        except (OSError, ValueError):
            pass

    # PreCompact strictly returns empty stdout
    return 0, ""


def handle_hook_event(
    event_name: str,
    stdin_raw: str,
    *,
    env: Mapping[str, str] | None = None,
    output_stream: Any = None,
) -> tuple[int, str]:
    """Fail-open Hook dispatcher. Always returns exit code 0 unless output_stream flush fails."""
    try:
        ev = (event_name or "").strip()
        if ev not in ("SessionStart", "UserPromptSubmit", "PreCompact"):
            return 0, ""
        if not stdin_raw or not stdin_raw.strip():
            return 0, ""

        parsed = json.loads(stdin_raw)
        if not isinstance(parsed, dict):
            return 0, ""

        environ = os.environ if env is None else env
        raw_sid = parsed.get("session_id") or parsed.get("thread_id") or environ.get("CODEX_THREAD_ID")
        session_id = str(raw_sid).strip() if isinstance(raw_sid, str) else ""
        raw_cwd = parsed.get("cwd")
        cwd = str(raw_cwd).strip() if isinstance(raw_cwd, str) else ""

        ws_canonical_root: str | None = None
        if cwd:
            ws_canonical_root, _ = resolve_canonical_workspace_root(cwd)

        has_official_env = any(environ.get(k, "").strip() for k in _OFFICIAL_DATA_ENV_VARS)
        data_dir = resolve_data_dir(
            environ,
            sync_anchor=has_official_env,
            current_canonical_root=ws_canonical_root,
        )

        if ev == "SessionStart":
            return _handle_session_start(
                parsed,
                data_dir,
                environ,
                session_id=session_id,
                cwd=cwd,
                output_stream=output_stream,
            )
        if ev == "UserPromptSubmit":
            code, out = _handle_user_prompt_submit(
                parsed,
                data_dir,
                environ,
                session_id=session_id,
                cwd=cwd,
            )
            if out and output_stream is not None:
                try:
                    _flush_hook_text_to_stream(output_stream, out)
                except (OSError, UnicodeError):
                    return 0, ""
                return code, ""
            return code, out
        if ev == "PreCompact":
            return _handle_pre_compact(
                parsed,
                data_dir,
                environ,
                session_id=session_id,
                cwd=cwd,
            )
        return 0, ""
    except Exception:
        return 0, ""

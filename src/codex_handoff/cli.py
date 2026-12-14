"""Command-line interface for codex-context-handoff."""

from __future__ import annotations

import argparse
import errno
import json
import os
import re
import sys
import time
from pathlib import Path
from typing import Any, Mapping, Sequence

from codex_handoff import installer
from codex_handoff.git_probe import collect_git_facts
from codex_handoff.hooks import handle_hook_event
from codex_handoff.lock import LockTimeoutError
from codex_handoff.paths import (
    is_managed_monitor_file,
    resolve_codex_home,
    resolve_data_dir,
    resolve_plugin_root,
    resolve_raw_data_dir_candidate,
    resolve_workspace_identity,
)
from codex_handoff.schema import SchemaValidationError
from codex_handoff.store import BranchDriftError, CrossWorkspaceClaimError, HandoffStore
from codex_handoff.transcript import resolve_session_binding

SANDBOX_BLOCKED_CODE = "HANDOFF_SANDBOX_WRITE_BLOCKED"
_HEARTBEAT_RECENCY_SECONDS = 86400 * 7
_OFFICIAL_DATA_ENV_VARS = ("PLUGIN_DATA", "CLAUDE_PLUGIN_DATA", "CODEX_PLUGIN_DATA")


def _reconfigure_stdio_utf8() -> None:
    for stream in (sys.stdin, sys.stdout, sys.stderr):
        reconf = getattr(stream, "reconfigure", None)
        enc = str(getattr(stream, "encoding", "") or "").lower().replace("-", "")
        if callable(reconf) and enc != "utf8":
            try:
                reconf(encoding="utf-8", errors="replace")
            except Exception:
                pass


def _is_permission_like_oserror(exc: BaseException) -> bool:
    if isinstance(exc, CrossWorkspaceClaimError):
        return False
    if isinstance(exc, PermissionError):
        return True
    if isinstance(exc, OSError) and exc.errno in (errno.EPERM, errno.EACCES, errno.EROFS):
        return True
    return False


def _is_sandbox_write_error(
    exc: BaseException,
    *,
    cmd: str | None = None,
    is_write_cmd: bool = True,
    data_dir: Path | None = None,
    codex_home: Path | None = None,
) -> bool:
    if not is_write_cmd or not _is_permission_like_oserror(exc):
        return False
    if cmd in ("install", "uninstall"):
        return False
    err_fname = getattr(exc, "filename", None)
    if isinstance(err_fname, (str, os.PathLike)) and str(err_fname):
        try:
            err_path = Path(err_fname).expanduser().resolve()
        except OSError:
            return True
        allowed_roots: list[Path] = []
        if data_dir is not None:
            try:
                allowed_roots.append(Path(data_dir).expanduser().resolve())
            except OSError:
                pass
        if codex_home is not None:
            try:
                allowed_roots.append(Path(codex_home).expanduser().resolve() / "plugins")
            except OSError:
                pass
        if allowed_roots:
            for root in allowed_roots:
                try:
                    err_path.relative_to(root)
                    return True
                except ValueError:
                    continue
            return False
    return True


def detect_hook_runtime_active(
    data_dir: Path,
    codex_home: Path,
    session_id: str | None,
) -> bool:
    """Empirically detect whether Codex lifecycle Hooks are active for the current host/session."""
    resolved_home = Path(codex_home).expanduser().resolve()
    cfg_path = resolved_home / "config.toml"
    cfg_text = ""
    explicit_flag: bool | None = None
    if cfg_path.is_file():
        try:
            cfg_text = cfg_path.read_text(encoding="utf-8", errors="replace")
            m = re.search(
                r"(?m)^\s*(?:codex_hooks|hooks)\s*=\s*(true|false)\b",
                cfg_text,
                re.IGNORECASE,
            )
            if m:
                explicit_flag = m.group(1).lower() == "true"
        except OSError:
            pass

    if explicit_flag is False:
        return False

    has_global_hooks = bool(installer.installed_global_hook_events(resolved_home))
    has_cache_hooks = installer.has_marketplace_plugin_cache_hooks(
        resolved_home,
        config_text=cfg_text,
    )
    if not has_global_hooks and not has_cache_hooks:
        return False

    now = time.time()
    store = HandoffStore(data_dir)
    if session_id and session_id.strip():
        mon = store.read_monitor(session_id)
        hb = mon.get("last_hook_heartbeat_at")
        return bool(
            isinstance(hb, (int, float))
            and hb > 0
            and (now - float(hb)) <= _HEARTBEAT_RECENCY_SECONDS
        )

    if explicit_flag is True:
        return True

    mon_dir = Path(data_dir) / "monitors"
    if mon_dir.is_dir() and not mon_dir.is_symlink():
        for mf in mon_dir.glob("*.json"):
            if not is_managed_monitor_file(mf):
                continue
            try:
                loaded = json.loads(mf.read_text(encoding="utf-8"))
                hb = loaded.get("last_hook_heartbeat_at") if isinstance(loaded, dict) else None
                if (
                    isinstance(hb, (int, float))
                    and hb > 0
                    and (now - float(hb)) <= _HEARTBEAT_RECENCY_SECONDS
                ):
                    return True
            except (OSError, ValueError):
                continue
    return False


def _load_cognition_input(
    *,
    use_stdin: bool,
    file_path: str | None,
    optional: bool = False,
) -> Mapping[str, Any] | None:
    raw_text: str | None = None
    if file_path:
        p = Path(file_path).expanduser()
        try:
            if not p.is_file():
                raise SchemaValidationError([f"input file does not exist: {file_path}"])
            raw_text = p.read_text(encoding="utf-8")
        except OSError as exc:
            raise SchemaValidationError([f"unable to read input file {file_path}: {exc}"]) from exc
    elif use_stdin:
        raw_text = sys.stdin.read()
    elif optional:
        return None
    else:
        raise SchemaValidationError(["must pass --stdin or --file <json_path> with cognition JSON"])

    if not raw_text or not raw_text.strip():
        if optional and not use_stdin and not file_path:
            return None
        raise SchemaValidationError(["empty JSON input on stdin/file; provide cognition JSON object"])

    try:
        parsed = json.loads(raw_text)
    except ValueError as exc:
        raise SchemaValidationError([f"invalid JSON syntax: {exc}"]) from exc

    if not isinstance(parsed, Mapping):
        raise SchemaValidationError(["cognition JSON root must be an object {...}"])
    return parsed


def _build_pack_receipt(
    commit_result: Mapping[str, Any],
    *,
    hook_active: bool,
) -> dict[str, Any]:
    pkt = commit_result["packet"]
    hid = str(pkt["handoff_id"])
    auto_ready = bool(commit_result["auto_inject_ready"])
    conflicts = list(commit_result.get("conflicting_pending") or [])
    git_info = (pkt.get("hard_facts") or {}).get("git") or {}
    cognition = pkt.get("cognition") or {}
    probe_error = git_info.get("git_probe_status") == "probe_error"
    scan_complete = bool(commit_result.get("workspace_scan_complete", True))
    corrupt_active = list(commit_result.get("corrupt_active_ids") or [])

    if hook_active and auto_ready:
        primary = (
            f"直接在此目录同分支新开会话（或执行 /clear）即可自动完整载入；"
            f"也可随时输入短口令：接力 {hid}"
        )
    elif probe_error:
        primary = (
            f"当前工作区 Git 元数据探测异常，为防止跨分支误投递已暂停自动注入；"
            f"修复 Git 状态前请在新会话使用显式短口令恢复：接力 {hid}"
        )
    elif not scan_complete:
        primary = (
            f"当前工作区存在无法读取的交接包文件，无法完整核验同分支冲突，已暂停自动注入；"
            f"请检查数据目录权限（或运行 `codex-handoff doctor --fix-permissions`），"
            f"或在新会话粘贴显式短口令恢复：接力 {hid}"
        )
    elif corrupt_active:
        bad_ids = ", ".join(str(x) for x in corrupt_active[:5])
        primary = (
            f"当前工作区存在损坏的未消费交接包（{bad_ids}），自动注入已暂停；"
            f"请在新会话粘贴显式短口令 `接力 {hid}` 恢复。"
        )
    elif not auto_ready:
        conflict_ids = ", ".join(str(c.get("handoff_id")) for c in conflicts if c.get("handoff_id"))
        primary = (
            f"同分支存在其他会话的未消费包（{conflict_ids}），自动注入已暂停；"
            f"请在新会话粘贴短口令 `接力 {hid}`，或执行 `commit --id {hid} --supersede` 归档旧包。"
        )
    else:
        primary = f"当前宿主未检测到活跃生命周期 Hook，请在新会话粘贴短口令恢复：接力 {hid}"

    receipt: dict[str, Any] = {
        "ok": True,
        "handoff_id": hid,
        "status": pkt["status"],
        "workspace_id": pkt["workspace_id"],
        "branch": git_info.get("branch"),
        "head_commit": git_info.get("head_commit"),
        "title": cognition.get("title"),
        "hook_runtime_active": hook_active,
        "auto_inject_ready": auto_ready,
        "conflicting_pending": conflicts,
        "superseded_ids": list(commit_result.get("superseded_ids") or []),
        "resume_token": f"接力 {hid}",
        "primary_instruction": primary,
    }
    if pkt.get("cloned_from_backup_id"):
        receipt["cloned_from_backup_id"] = pkt["cloned_from_backup_id"]
    return receipt


def _emit_output(payload: Mapping[str, Any], *, as_json: bool, human_text: str) -> None:
    if as_json:
        sys.stdout.write(json.dumps(payload, ensure_ascii=False, indent=2) + "\n")
    else:
        sys.stdout.write(human_text.rstrip() + "\n")
    sys.stdout.flush()


def _emit_error(
    code: str,
    message: str,
    *,
    as_json: bool,
    errors: list[str] | None = None,
    extra: Mapping[str, Any] | None = None,
) -> None:
    payload: dict[str, Any] = {
        "ok": False,
        "error_code": code,
        "message": message,
        "errors": errors or [message],
    }
    if extra:
        payload.update(extra)
    if as_json:
        sys.stdout.write(json.dumps(payload, ensure_ascii=False, indent=2) + "\n")
        sys.stdout.flush()
    else:
        lines = [f"[{code}] {message}"]
        if errors and len(errors) > 1:
            for item in errors:
                lines.append(f"  - {item}")
        sys.stderr.write("\n".join(lines) + "\n")
        sys.stderr.flush()


def _build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="codex-handoff",
        description="Lossless context handoff CLI & lifecycle Hooks for OpenAI Codex.",
    )
    sub = parser.add_subparsers(dest="subcommand")

    # pack
    p_pack = sub.add_parser("pack", help="Single-step atomic capture + validation into pending packet")
    p_pack.add_argument("--cwd", default=None, help="Target workspace directory")
    p_pack.add_argument("--stdin", action="store_true", help="Read cognition JSON from stdin")
    p_pack.add_argument("--file", default=None, help="Read cognition JSON from file path")
    p_pack.add_argument("--from-backup", default=None, help="Upgrade an existing PreCompact backup packet ID")
    p_pack.add_argument("--allow-cross-workspace", action="store_true", help="Allow upgrading backup across workspaces")
    p_pack.add_argument("--session-id", default=None, help="Explicit Codex session/thread ID")
    p_pack.add_argument("--supersede", action="store_true", help="Supersede older same-branch pending packets")
    p_pack.add_argument("--json", action="store_true", help="Emit machine-readable JSON receipt")

    # prepare
    p_prep = sub.add_parser("prepare", help="Capture deterministic hard facts (preview or draft)")
    p_prep.add_argument("--cwd", default=None, help="Target workspace directory")
    p_prep.add_argument("--preview", action="store_true", help="Read-only preview without writing PLUGIN_DATA")
    p_prep.add_argument("--from-backup", default=None, help="Clone context from an existing backup packet ID")
    p_prep.add_argument("--allow-cross-workspace", action="store_true", help="Allow cloning backup across workspaces")
    p_prep.add_argument("--session-id", default=None, help="Explicit Codex session/thread ID")
    p_prep.add_argument("--json", action="store_true", help="Emit JSON output")

    # commit
    p_com = sub.add_parser("commit", help="Validate cognition and promote draft (or supersede pending)")
    p_com.add_argument("--cwd", default=None, help="Target workspace directory")
    p_com.add_argument("--id", required=True, dest="draft_id", help="Draft or pending handoff ID")
    p_com.add_argument("--stdin", action="store_true", help="Read cognition JSON from stdin")
    p_com.add_argument("--file", default=None, help="Read cognition JSON from file path")
    p_com.add_argument("--session-id", default=None, help="Explicit Codex session/thread ID")
    p_com.add_argument("--supersede", action="store_true", help="Supersede older same-branch pending packets")
    p_com.add_argument("--allow-branch-drift", action="store_true", help="Allow branch change since prepare")
    p_com.add_argument("--json", action="store_true", help="Emit JSON receipt")

    # claim
    p_claim = sub.add_parser("claim", help="Claim and render a handoff packet for session intake")
    p_claim.add_argument("handoff_id", nargs="?", default=None, help="Optional handoff ID (e.g. hf-8f3c2a)")
    p_claim.add_argument("--cwd", default=None, help="Current workspace directory")
    p_claim.add_argument("--session-id", default=None, help="Current session ID")
    p_claim.add_argument("--reclaim", action="store_true", help="Force re-reading consumed/leased/archived packet")
    p_claim.add_argument("--allow-cross-workspace", action="store_true", help="Allow claiming across unrelated repos")
    p_claim.add_argument("--json", action="store_true", help="Emit JSON output instead of raw Markdown")

    # status
    p_stat = sub.add_parser("status", help="Inspect active handoff status for workspace")
    p_stat.add_argument("--cwd", default=None, help="Workspace directory")
    p_stat.add_argument("--json", action="store_true", help="Emit JSON status")

    # list
    p_list = sub.add_parser("list", help="List handoff packets")
    p_list.add_argument("--cwd", default=None, help="Workspace directory")
    p_list.add_argument("--all", action="store_true", dest="include_all", help="List across all workspaces")
    p_list.add_argument("--json", action="store_true", help="Emit JSON list")

    # cancel
    p_can = sub.add_parser("cancel", help="Cancel a pending/leased handoff packet")
    p_can.add_argument("handoff_id", help="Handoff packet ID")
    p_can.add_argument("--cwd", default=None, help="Workspace directory")
    p_can.add_argument("--json", action="store_true", help="Emit JSON output")

    # gc
    p_gc = sub.add_parser("gc", help="Run split-pool garbage collection and orphan archival")
    p_gc.add_argument("--cwd", default=None, help="Workspace directory")
    p_gc.add_argument("--all", action="store_true", dest="all_workspaces", help="GC across all workspaces")
    p_gc.add_argument("--dry-run", action="store_true", help="Report counts without deleting files")
    p_gc.add_argument("--json", action="store_true", help="Emit JSON stats")

    # hook
    p_hook = sub.add_parser("hook", help="Execute lifecycle hook (SessionStart|UserPromptSubmit|PreCompact)")
    p_hook.add_argument("event", help="Hook event name")

    # install
    p_inst = sub.add_parser("install", help="Idempotently install global ~/.codex/hooks.json and skills")
    p_inst.add_argument("--codex-home", default=None, help="Override CODEX_HOME directory")
    p_inst.add_argument(
        "--migrate-from",
        action="append",
        default=[],
        help="Explicitly migrate a pre-manifest plugin root path (repeatable)",
    )
    p_inst.add_argument(
        "--adopt-legacy",
        action="store_true",
        help="Explicitly adopt and replace pre-manifest codex-handoff hook/symlink entries",
    )
    p_inst.add_argument("--json", action="store_true", help="Emit JSON result")

    # uninstall
    p_uninst = sub.add_parser("uninstall", help="Remove plugin-managed global hooks and skill links")
    p_uninst.add_argument("--codex-home", default=None, help="Override CODEX_HOME directory")
    p_uninst.add_argument(
        "--migrate-from",
        action="append",
        default=[],
        help="Explicitly clean up a pre-manifest plugin root path (repeatable)",
    )
    p_uninst.add_argument(
        "--adopt-legacy",
        action="store_true",
        help="Explicitly clean up pre-manifest codex-handoff hook/symlink entries",
    )
    p_uninst.add_argument("--json", action="store_true", help="Emit JSON result")

    # doctor
    p_doc = sub.add_parser("doctor", help="Diagnose PLUGIN_DATA permissions, hooks, and writable_roots config")
    p_doc.add_argument("--cwd", default=None, help="Current workspace directory")
    p_doc.add_argument("--codex-home", default=None, help="Override CODEX_HOME directory")
    p_doc.add_argument("--fix-permissions", action="store_true", help="Tighten PLUGIN_DATA dirs/files to 0700/0600")
    p_doc.add_argument("--json", action="store_true", help="Emit JSON report")

    return parser


def main(argv: Sequence[str] | None = None) -> int:
    _reconfigure_stdio_utf8()
    parser = _build_parser()
    args_list = list(sys.argv[1:] if argv is None else argv)
    if not args_list:
        parser.print_help()
        return 2

    try:
        args = parser.parse_args(args_list)
    except SystemExit as exc:
        return int(exc.code) if isinstance(exc.code, int) else 2

    cmd = args.subcommand
    if not cmd:
        parser.print_help()
        return 2

    if cmd == "hook":
        raw_buf = getattr(sys.stdin, "buffer", None)
        if raw_buf is not None:
            try:
                hook_stdin = raw_buf.read().decode("utf-8", errors="replace")
            except Exception:
                hook_stdin = ""
        else:
            try:
                hook_stdin = sys.stdin.read()
            except Exception:
                hook_stdin = ""
        code, out = handle_hook_event(args.event, hook_stdin, output_stream=sys.stdout)
        if out:
            sys.stdout.write(out)
            if not out.endswith("\n"):
                sys.stdout.write("\n")
            sys.stdout.flush()
        return code

    as_json = bool(getattr(args, "json", False))
    explicit_cwd = getattr(args, "cwd", None)
    cwd_missing = False
    if explicit_cwd:
        raw_cwd = str(explicit_cwd)
    else:
        try:
            raw_cwd = os.getcwd()
        except OSError:
            raw_cwd = ""
            cwd_missing = True

    ws = (
        resolve_workspace_identity(raw_cwd)
        if raw_cwd
        else resolve_workspace_identity("/__deleted_working_directory__")
    )

    override_codex_home = getattr(args, "codex_home", None)
    effective_env = dict(os.environ)
    if override_codex_home:
        effective_env["CODEX_HOME"] = str(Path(override_codex_home).expanduser().resolve())

    codex_home = resolve_codex_home(effective_env)
    data_dir = resolve_raw_data_dir_candidate(effective_env)

    needs_workspace = cmd in ("pack", "prepare", "commit", "claim", "status", "cancel") or (
        cmd == "list" and not getattr(args, "include_all", False)
    ) or (
        cmd == "gc" and not getattr(args, "all_workspaces", False)
    )
    is_data_write_cmd = False

    try:
        if cmd == "install":
            res = installer.install_global(
                codex_home,
                resolve_plugin_root(),
                migrate_from=list(getattr(args, "migrate_from", None) or ()),
                adopt_legacy=bool(getattr(args, "adopt_legacy", False)),
            )
            if res.get("migration_required"):
                human_lines = [
                    f"检测到未记录托管清单的旧版安装冲突，未修改 {res['hooks_file']}",
                    str(res.get("migration_hint") or ""),
                ]
            else:
                human_lines = [
                    f"已安装全局 Hooks 至 {res['hooks_file']}",
                    f"已链接 Skills: {', '.join(res['skills_linked']) or '(none)'}",
                ]
                if res.get("skipped_conflicts"):
                    human_lines.append(
                        f"部分安装（跳过冲突路径）: {', '.join(res['skipped_conflicts'])}"
                    )
            _emit_output(res, as_json=as_json, human_text="\n".join(x for x in human_lines if x))
            return 0 if res.get("ok", True) else 1

        if cmd == "uninstall":
            res = installer.uninstall_global(
                codex_home,
                resolve_plugin_root(),
                migrate_from=list(getattr(args, "migrate_from", None) or ()),
                adopt_legacy=bool(getattr(args, "adopt_legacy", False)),
            )
            if res.get("migration_required"):
                human = (
                    f"未完成清理：{res['hooks_file']} 中存在未记录托管清单的旧版 Hooks，未作修改\n"
                    f"{res.get('migration_hint') or ''}"
                ).strip()
            else:
                human = (
                    f"已从 {res['hooks_file']} 清理插件 Hooks ({', '.join(res['events_cleaned']) or 'none'})\n"
                    f"已移除 Skills: {', '.join(res['skills_unlinked']) or '(none)'}"
                )
            _emit_output(res, as_json=as_json, human_text=human)
            return 0 if res.get("ok", True) else 1

        if cmd == "doctor":
            is_data_write_cmd = bool(args.fix_permissions)
            ws_roots = [ws.canonical_root] if raw_cwd else ()
            try:
                checked_dir = resolve_data_dir(
                    effective_env,
                    sync_anchor=False,
                    current_canonical_root=ws.canonical_root if raw_cwd else None,
                )
            except ValueError:
                if args.fix_permissions:
                    raise
                checked_dir = data_dir
            rep = installer.run_doctor(
                codex_home,
                checked_dir,
                fix_permissions=bool(args.fix_permissions),
                workspace_roots=ws_roots,
            )
            human_lines = [
                f"Healthy: {rep['healthy']} | Data Dir: {rep['data_dir']}",
                f"codex_hooks in config.toml: {rep['codex_hooks_enabled']}",
                f"Installed global hook events: {', '.join(rep['hooks_installed_events']) or '(none)'}",
                f"Permissions fixed: {rep['permissions_fixed']}",
            ]
            if rep["loose_permissions"]:
                human_lines.append("Issues: " + "; ".join(rep["loose_permissions"]))
            if rep["writable_roots_toml"]:
                human_lines.extend(
                    [
                        "",
                        "Recommended narrow writable_roots in ~/.codex/config.toml:",
                        rep["writable_roots_toml"].rstrip(),
                    ]
                )
            if rep.get("default_rules_snippet"):
                human_lines.extend(
                    [
                        "",
                        rep["default_rules_snippet"].rstrip(),
                    ]
                )
            _emit_output(rep, as_json=as_json, human_text="\n".join(human_lines))
            return 0

        if cwd_missing and needs_workspace:
            raise ValueError("Current working directory no longer exists; pass --cwd <dir> explicitly.")

        is_write_cmd = (
            cmd in ("pack", "commit", "claim", "cancel")
            or (cmd == "prepare" and not bool(args.preview))
            or (cmd == "gc" and not bool(args.dry_run))
        )
        is_data_write_cmd = is_write_cmd
        has_official_env = any(effective_env.get(k, "").strip() for k in _OFFICIAL_DATA_ENV_VARS)
        data_dir = resolve_data_dir(
            effective_env,
            sync_anchor=(is_write_cmd and has_official_env),
            current_canonical_root=ws.canonical_root if raw_cwd else None,
        )
        store = HandoffStore(data_dir, env=effective_env)
        if cmd == "pack":
            cognition = _load_cognition_input(
                use_stdin=bool(args.stdin),
                file_path=args.file,
                optional=False,
            )
            res = store.commit_packet(
                raw_cwd,
                cognition=cognition,
                draft_id=None,
                from_backup_id=args.from_backup,
                session_id=args.session_id,
                supersede=bool(args.supersede),
                allow_cross_workspace=bool(args.allow_cross_workspace),
            )
            sid = (res["packet"].get("hard_facts") or {}).get("source_session_id") or args.session_id
            hook_active = detect_hook_runtime_active(data_dir, codex_home, sid)
            receipt = _build_pack_receipt(res, hook_active=hook_active)
            human = (
                f"已生成交接包: {receipt['handoff_id']} ({receipt['title']})\n"
                f"分支: {receipt['branch'] or '(non-git)'} | Hook 自动注入就绪: "
                f"{'是' if (receipt['hook_runtime_active'] and receipt['auto_inject_ready']) else '否'}\n"
                f"下一步指引: {receipt['primary_instruction']}"
            )
            _emit_output(receipt, as_json=as_json, human_text=human)
            return 0

        if cmd == "prepare":
            draft = store.create_draft(
                raw_cwd,
                session_id=args.session_id,
                from_backup_id=args.from_backup,
                preview_only=bool(args.preview),
                allow_cross_workspace=bool(args.allow_cross_workspace),
            )
            if args.preview or as_json:
                sys.stdout.write(json.dumps(draft, ensure_ascii=False, indent=2) + "\n")
                sys.stdout.flush()
            else:
                sys.stdout.write(
                    f"已创建交接草稿: {draft['handoff_id']} (workspace: {draft['workspace_id']})\n"
                )
                sys.stdout.flush()
            return 0

        if cmd == "commit":
            cognition = _load_cognition_input(
                use_stdin=bool(args.stdin),
                file_path=args.file,
                optional=bool(args.supersede),
            )
            res = store.commit_packet(
                raw_cwd,
                cognition=cognition,
                draft_id=args.draft_id,
                session_id=args.session_id,
                supersede=bool(args.supersede),
                allow_branch_drift=bool(args.allow_branch_drift),
            )
            sid = (res["packet"].get("hard_facts") or {}).get("source_session_id") or args.session_id
            hook_active = detect_hook_runtime_active(data_dir, codex_home, sid)
            receipt = _build_pack_receipt(res, hook_active=hook_active)
            human = (
                f"已提交交接包: {receipt['handoff_id']} ({receipt['title']})\n"
                f"下一步指引: {receipt['primary_instruction']}"
            )
            _emit_output(receipt, as_json=as_json, human_text=human)
            return 0

        if cmd == "claim":
            binding = resolve_session_binding(
                raw_cwd,
                explicit_session_id=args.session_id,
                env=effective_env,
            )
            claimed = store.claim_packet(
                raw_cwd,
                handoff_id=args.handoff_id,
                session_id=binding.session_id,
                reclaim=bool(args.reclaim),
                allow_cross_workspace=bool(args.allow_cross_workspace),
            )
            if as_json:
                sys.stdout.write(json.dumps(claimed, ensure_ascii=False, indent=2) + "\n")
            else:
                sys.stdout.write(claimed["markdown"])
                if not claimed["markdown"].endswith("\n"):
                    sys.stdout.write("\n")
            sys.stdout.flush()
            return 0

        if cmd == "status":
            binding = resolve_session_binding(raw_cwd, env=effective_env)
            live_git = collect_git_facts(raw_cwd)
            ws = HandoffStore._reconcile_ws_with_git(ws, live_git)
            packets = store.list_packets(raw_cwd, include_all=False)
            active = [p for p in packets if p.get("status") in ("pending", "leased")]
            backups = [p for p in packets if p.get("status") == "backup"]
            hook_active = detect_hook_runtime_active(data_dir, codex_home, binding.session_id)
            payload = {
                "ok": True,
                "workspace_id": ws.workspace_id,
                "canonical_root": ws.canonical_root,
                "branch": live_git.get("branch"),
                "head_commit": live_git.get("head_commit"),
                "hook_runtime_active": hook_active,
                "data_dir": str(data_dir),
                "active_packets": [
                    {
                        "handoff_id": p["handoff_id"],
                        "status": p["status"],
                        "branch": ((p.get("hard_facts") or {}).get("git") or {}).get("branch"),
                        "title": (p.get("cognition") or {}).get("title"),
                    }
                    for p in active
                ],
                "latest_backup": backups[0]["handoff_id"] if backups else None,
            }
            lines = [
                f"Workspace: {ws.canonical_root} ({ws.workspace_id})",
                f"Branch: {live_git.get('branch') or '(non-git)'} | Hook Runtime Active: {hook_active}",
                f"Data Dir: {data_dir}",
            ]
            if active:
                lines.append("Active Packets:")
                for item in payload["active_packets"]:
                    lines.append(
                        f"  - {item['handoff_id']} [{item['status']}] "
                        f"branch={item['branch']} — {item['title']} (恢复口令: 接力 {item['handoff_id']})"
                    )
            else:
                lines.append("Active Packets: (none)")
            if payload["latest_backup"]:
                lines.append(f"Latest Backup: {payload['latest_backup']}")
            _emit_output(payload, as_json=as_json, human_text="\n".join(lines))
            return 0

        if cmd == "list":
            packets = store.list_packets(raw_cwd, include_all=bool(args.include_all))
            summaries = [
                {
                    "handoff_id": p["handoff_id"],
                    "status": p["status"],
                    "workspace_id": p["workspace_id"],
                    "branch": ((p.get("hard_facts") or {}).get("git") or {}).get("branch"),
                    "title": ((p.get("cognition") or p.get("backup_context") or {}).get("title") or "(draft)"),
                    "created_at": p.get("created_at"),
                }
                for p in packets
            ]
            payload = {"ok": True, "count": len(summaries), "packets": summaries}
            if summaries:
                human = "\n".join(
                    f"{s['handoff_id']}  [{s['status']:<15}]  {s['branch'] or '-':<18}  {s['title']}"
                    for s in summaries
                )
            else:
                human = "(no handoff packets)"
            _emit_output(payload, as_json=as_json, human_text=human)
            return 0

        if cmd == "cancel":
            cancelled = store.cancel_packet(raw_cwd, args.handoff_id)
            payload = {
                "ok": True,
                "handoff_id": cancelled["handoff_id"],
                "status": cancelled["status"],
            }
            _emit_output(
                payload,
                as_json=as_json,
                human_text=f"已取消交接包: {cancelled['handoff_id']}",
            )
            return 0

        if cmd == "gc":
            target_gc_ws_id: str | None = None
            if not args.all_workspaces:
                if (
                    raw_cwd
                    and not (data_dir / "workspaces" / ws.workspace_id).is_dir()
                    and (data_dir / "workspaces").is_dir()
                ):
                    ws = HandoffStore._reconcile_ws_with_git(ws, collect_git_facts(raw_cwd))
                target_gc_ws_id = ws.workspace_id
            stats = store.run_gc(
                workspace_id=target_gc_ws_id,
                all_workspaces=bool(args.all_workspaces),
                dry_run=bool(args.dry_run),
            )
            payload = {"ok": True, "dry_run": bool(args.dry_run), "stats": stats}
            human = "GC 完成: " + ", ".join(f"{k}={v}" for k, v in stats.items())
            _emit_output(payload, as_json=as_json, human_text=human)
            return 0

        parser.print_help()
        return 2

    except SchemaValidationError as exc:
        _emit_error(
            "HANDOFF_SCHEMA_VALIDATION_ERROR",
            str(exc),
            as_json=as_json,
            errors=exc.errors,
        )
        return 2
    except CrossWorkspaceClaimError as exc:
        _emit_error("HANDOFF_CROSS_WORKSPACE_BLOCKED", str(exc), as_json=as_json)
        return 1
    except BranchDriftError as exc:
        _emit_error("HANDOFF_BRANCH_DRIFT", str(exc), as_json=as_json)
        return 1
    except LockTimeoutError as exc:
        _emit_error("HANDOFF_LOCK_TIMEOUT", str(exc), as_json=as_json)
        return 1
    except KeyError as exc:
        msg = exc.args[0] if exc.args else str(exc)
        _emit_error("HANDOFF_NOT_FOUND", str(msg), as_json=as_json)
        return 1
    except ValueError as exc:
        _emit_error("HANDOFF_INVALID_STATE", str(exc), as_json=as_json)
        return 1
    except BaseException as exc:
        if _is_sandbox_write_error(
            exc,
            cmd=cmd,
            is_write_cmd=is_data_write_cmd,
            data_dir=data_dir,
            codex_home=codex_home,
        ):
            escaped = str(data_dir).replace("\\", "\\\\")
            hint = (
                f"Kernel sandbox blocked writing to PLUGIN_DATA ({data_dir}). "
                "Re-run this command with escalated sandbox permissions (require_escalated), "
                f'or add `[sandbox_workspace_write]\\nwritable_roots = ["{escaped}"]` to ~/.codex/config.toml.'
            )
            _emit_error(
                SANDBOX_BLOCKED_CODE,
                hint,
                as_json=as_json,
                extra={"data_dir": str(data_dir)},
            )
            return 3
        if _is_permission_like_oserror(exc):
            _emit_error("HANDOFF_PERMISSION_ERROR", str(exc), as_json=as_json)
            return 1
        raise

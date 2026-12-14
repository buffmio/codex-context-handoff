"""Idempotent global ~/.codex/hooks.json merger, skills linker, and doctor diagnostics."""

from __future__ import annotations

import json
import os
import re
import shlex
import shutil
import stat
import sys
import tempfile
from pathlib import Path
from typing import Any, Mapping, Sequence

from codex_handoff.paths import (
    _strip_win_extended_prefix,
    ensure_secure_dir,
    iter_managed_data_paths,
    resolve_plugin_root,
    validate_data_dir_safety,
)

HOOK_EVENTS = ("SessionStart", "UserPromptSubmit", "PreCompact")
SKILL_NAMES = ("handoff-pack", "handoff-resume")
_MANAGED_COPY_MARKER = ".codex_handoff_managed"
_MANAGED_BIN_SHIM_MARKER = "# codex-context-handoff-managed-shim"
_MANAGED_CMD_SHIM_MARKER = "REM codex-context-handoff-managed-shim"
_INSTALL_MANIFEST_NAME = ".codex-context-handoff-install.json"


def _atomic_write_general_json(target: Path, payload: dict[str, Any]) -> None:
    target.parent.mkdir(parents=True, exist_ok=True)
    content = json.dumps(payload, ensure_ascii=False, indent=2) + "\n"
    fd, tmp_name = tempfile.mkstemp(
        dir=str(target.parent),
        prefix=f".{target.name}.",
        suffix=".tmp",
    )
    tmp_path = Path(tmp_name)
    try:
        with os.fdopen(fd, "w", encoding="utf-8", newline="\n") as fh:
            fh.write(content)
            fh.flush()
            os.fsync(fh.fileno())
        os.replace(str(tmp_path), str(target))
    except BaseException:
        tmp_path.unlink(missing_ok=True)
        raise


def _clean_norm_slash(raw_val: str) -> str:
    s = _strip_win_extended_prefix(raw_val).replace("\\", "/")
    if len(s) > 1 and not re.match(r"^[A-Za-z]:/$", s):
        s = s.rstrip("/")
    return s


def _norm_path_variants(raw: str | Path) -> set[str]:
    s = _strip_win_extended_prefix(str(raw))
    expanded = os.path.expanduser(s)
    base_set = {_clean_norm_slash(s)}
    if not re.match(r"^[A-Za-z]:[\\/]", s) or os.name == "nt":
        base_set.add(_clean_norm_slash(os.path.abspath(expanded)))
        try:
            base_set.add(_clean_norm_slash(str(Path(expanded).resolve(strict=False))))
        except OSError:
            pass
    out: set[str] = set()
    for item in base_set:
        if not item:
            continue
        out.add(item)
        if os.name == "nt" or re.match(r"^[A-Za-z]:/", item):
            out.add(item.casefold())
    return out


def _load_install_manifest(codex_home: Path) -> dict[str, Any]:
    mfile = codex_home / _INSTALL_MANIFEST_NAME
    if mfile.is_symlink() or not mfile.is_file():
        return {"managed_plugin_roots": [], "managed_scripts": [], "managed_links": {}}
    try:
        loaded = json.loads(mfile.read_bytes().decode("utf-8"))
    except (OSError, ValueError):
        return {"managed_plugin_roots": [], "managed_scripts": [], "managed_links": {}}
    if not isinstance(loaded, dict) or loaded.get("plugin") != "codex-context-handoff":
        return {"managed_plugin_roots": [], "managed_scripts": [], "managed_links": {}}
    roots = [str(x) for x in (loaded.get("managed_plugin_roots") or []) if isinstance(x, str) and x]
    scripts = [str(x) for x in (loaded.get("managed_scripts") or []) if isinstance(x, str) and x]
    raw_links = loaded.get("managed_links")
    links = (
        {str(k): str(v) for k, v in raw_links.items() if isinstance(k, str) and isinstance(v, str)}
        if isinstance(raw_links, dict)
        else {}
    )
    return {
        "managed_plugin_roots": roots,
        "managed_scripts": scripts,
        "managed_links": links,
    }


def _save_install_manifest(
    codex_home: Path,
    *,
    roots: Sequence[str],
    scripts: Sequence[str],
    links: Mapping[str, str],
) -> None:
    payload = {
        "plugin": "codex-context-handoff",
        "managed_plugin_roots": sorted(set(roots)),
        "managed_scripts": sorted(set(scripts)),
        "managed_links": dict(sorted(links.items())),
    }
    _atomic_write_general_json(codex_home / _INSTALL_MANIFEST_NAME, payload)


def _is_managed_plugin_script(
    tok_norm: str,
    script_path: Path,
    codex_home: Path | None,
    manifest: Mapping[str, Any] | None = None,
) -> bool:
    if tok_norm in (
        "${CODEX_PLUGIN_ROOT}/bin/codex-handoff",
        "$CODEX_PLUGIN_ROOT/bin/codex-handoff",
    ):
        return True
    tok_variants = _norm_path_variants(tok_norm)
    if tok_variants & _norm_path_variants(script_path):
        return True
    if manifest is not None:
        for prev_script in manifest.get("managed_scripts") or ():
            if tok_variants & _norm_path_variants(prev_script):
                return True
        for prev_root in manifest.get("managed_plugin_roots") or ():
            for suffix in ("/bin/codex-handoff", "/bin/codex-handoff.cmd"):
                for rvar in _norm_path_variants(prev_root):
                    if f"{rvar}{suffix}" in tok_variants:
                        return True
    if codex_home is not None:
        home_norm = str(codex_home.resolve(strict=False)).replace("\\", "/").rstrip("/")
        for cand_resolved in tok_variants:
            if cand_resolved in (
                f"{home_norm}/bin/codex-handoff",
                f"{home_norm}/bin/codex-handoff.cmd",
            ):
                return True
            cache_prefix = f"{home_norm}/plugins/cache/"
            if cand_resolved.startswith(cache_prefix) and (
                cand_resolved.endswith("/bin/codex-handoff")
                or cand_resolved.endswith("/bin/codex-handoff.cmd")
            ):
                rel = cand_resolved[len(cache_prefix) :]
                parts = rel.split("/")
                # <marketplace>/codex-context-handoff/<version>/bin/codex-handoff
                if len(parts) >= 4 and parts[1] == "codex-context-handoff":
                    return True
    return False


def _extract_hook_script_token(command: str) -> str | None:
    try:
        tokens = [
            tok.strip("'\"")
            for tok in shlex.split(command, posix=(os.name != "nt"))
            if tok.strip("'\"")
        ]
    except ValueError:
        tokens = [tok.strip("'\"") for tok in command.split() if tok.strip("'\"")]

    if len(tokens) == 3:
        script_idx = 0
    elif len(tokens) == 4 and Path(tokens[0]).name.lower().startswith("python"):
        script_idx = 1
    else:
        return None

    if tokens[script_idx + 1] != "hook" or tokens[script_idx + 2] not in HOOK_EVENTS:
        return None
    return tokens[script_idx].replace("\\", "/")


def _is_plugin_hook_command(
    command: str,
    script_path: Path,
    codex_home: Path | None = None,
    manifest: Mapping[str, Any] | None = None,
) -> bool:
    tok_norm = _extract_hook_script_token(command)
    if tok_norm is None:
        return False
    return _is_managed_plugin_script(tok_norm, script_path, codex_home, manifest=manifest)


def installed_global_hook_events(
    codex_home: Path,
    plugin_root: Path | None = None,
) -> list[str]:
    """Return HOOK_EVENTS installed in <codex_home>/hooks.json verified via structured token parsing."""
    resolved_home = Path(codex_home).expanduser().resolve()
    hooks_path = resolved_home / "hooks.json"
    if hooks_path.is_symlink() or not hooks_path.is_file():
        return []
    try:
        hdoc = json.loads(hooks_path.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return []
    hmap = hdoc.get("hooks") if isinstance(hdoc, Mapping) else None
    if not isinstance(hmap, Mapping):
        return []

    resolved_plugin = Path(plugin_root or resolve_plugin_root()).expanduser().resolve()
    script_path = (resolved_plugin / "bin" / "codex-handoff").resolve()
    manifest = _load_install_manifest(resolved_home)
    installed: list[str] = []
    for ev in HOOK_EVENTS:
        raw_groups = hmap.get(ev)
        if not isinstance(raw_groups, list):
            continue
        matched_ev = False
        for group in raw_groups:
            if not isinstance(group, Mapping):
                continue
            cmds: list[str] = []
            inner = group.get("hooks")
            if isinstance(inner, list):
                for h in inner:
                    if isinstance(h, Mapping) and isinstance(h.get("command"), str):
                        cmds.append(h["command"])
            elif isinstance(group.get("command"), str):
                cmds.append(group["command"])
            for cmd in cmds:
                tok_norm = _extract_hook_script_token(cmd)
                if tok_norm is None:
                    continue
                if (
                    _is_managed_plugin_script(
                        tok_norm, script_path, resolved_home, manifest=manifest
                    )
                    or tok_norm.endswith("/bin/codex-handoff")
                    or tok_norm.endswith("/bin/codex-handoff.cmd")
                ):
                    matched_ev = True
                    break
            if matched_ev:
                installed.append(ev)
                break
    return installed


def _is_marketplace_plugin_disabled_in_config(config_text: str, marketplace: str) -> bool:
    if not config_text:
        return False
    target_key = f"codex-context-handoff@{marketplace}".lower()
    in_section = False
    for raw_line in config_text.splitlines():
        line = raw_line.split("#", 1)[0].strip()
        if not line:
            continue
        if line.startswith("[") and line.endswith("]"):
            sec = line[1:-1].strip().lower().replace("'", '"')
            in_section = sec == f'plugins."{target_key}"'
            continue
        if in_section:
            m = re.match(r"^enabled\s*=\s*(true|false)\b", line, re.IGNORECASE)
            if m:
                return m.group(1).lower() == "false"
    return False


def has_marketplace_plugin_cache_hooks(
    codex_home: Path,
    *,
    config_text: str | None = None,
) -> bool:
    """Check whether an enabled Marketplace cache installation of codex-context-handoff exists."""
    resolved_home = Path(codex_home).expanduser().resolve()
    cache_root = resolved_home / "plugins" / "cache"
    if cache_root.is_symlink() or not cache_root.is_dir():
        return False
    cfg = config_text
    if cfg is None:
        cfg_path = resolved_home / "config.toml"
        if cfg_path.is_file():
            try:
                cfg = cfg_path.read_text(encoding="utf-8", errors="replace")
            except OSError:
                cfg = ""
        else:
            cfg = ""
    try:
        for hooks_file in cache_root.glob("*/codex-context-handoff/*/hooks/hooks.json"):
            if hooks_file.is_symlink() or not hooks_file.is_file():
                continue
            rel_parts = hooks_file.relative_to(cache_root).parts
            marketplace = rel_parts[0] if rel_parts else ""
            if marketplace and _is_marketplace_plugin_disabled_in_config(cfg or "", marketplace):
                continue
            return True
    except OSError:
        return False
    return False


def _find_unmanaged_handoff_hook_roots(
    hooks_doc: Mapping[str, Any],
    script_path: Path,
    codex_home: Path,
    manifest: Mapping[str, Any],
) -> list[str]:
    """Find competing unmanifested `<root>/bin/codex-handoff(.cmd) hook <Event>` roots in hooks.json."""
    hooks_map = hooks_doc.get("hooks")
    if not isinstance(hooks_map, Mapping):
        return []
    found_roots: list[str] = []
    for event in HOOK_EVENTS:
        raw_groups = hooks_map.get(event)
        if not isinstance(raw_groups, list):
            continue
        for group in raw_groups:
            if not isinstance(group, Mapping):
                continue
            cmds: list[str] = []
            inner = group.get("hooks")
            if isinstance(inner, list):
                for h in inner:
                    if isinstance(h, Mapping) and isinstance(h.get("command"), str):
                        cmds.append(h["command"])
            elif isinstance(group.get("command"), str):
                cmds.append(group["command"])
            for cmd in cmds:
                tok_norm = _extract_hook_script_token(cmd)
                if tok_norm is None:
                    continue
                if _is_managed_plugin_script(tok_norm, script_path, codex_home, manifest=manifest):
                    continue
                if tok_norm.endswith("/bin/codex-handoff") or tok_norm.endswith("/bin/codex-handoff.cmd"):
                    root_cand = tok_norm.rsplit("/bin/", 1)[0]
                    if root_cand and root_cand not in found_roots:
                        found_roots.append(root_cand)
    return found_roots


def _augment_manifest_for_migration(
    manifest: Mapping[str, Any],
    *,
    migrate_from: Sequence[str | Path],
    adopt_roots: Sequence[str],
) -> dict[str, Any]:
    roots = list(manifest.get("managed_plugin_roots") or [])
    scripts = list(manifest.get("managed_scripts") or [])
    links = dict(manifest.get("managed_links") or {})
    for item in (*migrate_from, *adopt_roots):
        if not item:
            continue
        for rvar in _norm_path_variants(item):
            if rvar not in roots:
                roots.append(rvar)
            for sfx in ("/bin/codex-handoff", "/bin/codex-handoff.cmd"):
                sc = f"{rvar}{sfx}"
                if sc not in scripts:
                    scripts.append(sc)
    return {
        "managed_plugin_roots": roots,
        "managed_scripts": scripts,
        "managed_links": links,
    }


def _is_owned_symlink(
    link_path: Path,
    expected_target: Path,
    *,
    codex_home: Path | None = None,
    manifest: Mapping[str, Any] | None = None,
) -> bool:
    if not link_path.is_symlink():
        return False
    try:
        raw_target = os.readlink(link_path)
    except OSError:
        return False
    target_path = Path(raw_target)
    abs_target = target_path if target_path.is_absolute() else (link_path.parent / target_path)
    target_variants = _norm_path_variants(abs_target)

    if target_variants & _norm_path_variants(expected_target):
        return True

    if manifest is not None:
        links_map = manifest.get("managed_links") or {}
        for lvar in _norm_path_variants(link_path):
            rec_target = links_map.get(lvar)
            if isinstance(rec_target, str) and (target_variants & _norm_path_variants(rec_target)):
                return True
        for prev_root in manifest.get("managed_plugin_roots") or ():
            for rvar in _norm_path_variants(prev_root):
                if (
                    f"{rvar}/skills/{link_path.name}" in target_variants
                    or f"{rvar}/bin/{link_path.name}" in target_variants
                ):
                    return True

    if codex_home is not None:
        try:
            cache_norm = str((codex_home / "plugins" / "cache").resolve(strict=False)).replace("\\", "/").rstrip("/") + "/"
            for tvar in target_variants:
                if tvar.startswith(cache_norm):
                    parts = tvar[len(cache_norm) :].split("/")
                    if len(parts) >= 3 and parts[1] == "codex-context-handoff":
                        return True
        except OSError:
            pass
    return False


def _load_validated_hooks_doc(hooks_file: Path) -> dict[str, Any]:
    try:
        raw_text = hooks_file.read_text(encoding="utf-8")
    except OSError as exc:
        raise ValueError(f"Unable to read existing hooks.json ({hooks_file}): {exc}") from exc
    try:
        parsed = json.loads(raw_text)
    except ValueError as exc:
        raise ValueError(
            f"Refusing to overwrite malformed hooks.json ({hooks_file}): {exc}"
        ) from exc
    if not isinstance(parsed, dict):
        raise ValueError(
            f"Refusing to overwrite hooks.json ({hooks_file}): root JSON value must be an object"
        )
    if "hooks" in parsed and not isinstance(parsed["hooks"], dict):
        raise ValueError(
            f"Refusing to overwrite hooks.json ({hooks_file}): 'hooks' key must be an object"
        )
    return parsed


def _filter_event_groups(
    raw_groups: Any,
    script_path: Path,
    codex_home: Path | None = None,
    manifest: Mapping[str, Any] | None = None,
) -> list[dict[str, Any]]:
    if not isinstance(raw_groups, list):
        return []
    kept_groups: list[dict[str, Any]] = []
    for group in raw_groups:
        if not isinstance(group, dict):
            continue
        inner = group.get("hooks")
        if isinstance(inner, list):
            remaining_hooks = [
                h
                for h in inner
                if not (
                    isinstance(h, dict)
                    and isinstance(h.get("command"), str)
                    and _is_plugin_hook_command(
                        h["command"], script_path, codex_home, manifest=manifest
                    )
                )
            ]
            if remaining_hooks:
                updated_group = dict(group)
                updated_group["hooks"] = remaining_hooks
                kept_groups.append(updated_group)
        elif isinstance(group.get("command"), str):
            if not _is_plugin_hook_command(
                group["command"], script_path, codex_home, manifest=manifest
            ):
                kept_groups.append(group)
        else:
            kept_groups.append(group)
    return kept_groups


def _link_or_copy_skill(
    src_dir: Path,
    dst_dir: Path,
    *,
    codex_home: Path,
    manifest: Mapping[str, Any] | None = None,
) -> bool:
    dst_dir.parent.mkdir(parents=True, exist_ok=True)
    if dst_dir.is_symlink():
        if _is_owned_symlink(dst_dir, src_dir, codex_home=codex_home, manifest=manifest):
            dst_dir.unlink()
        else:
            return False
    elif dst_dir.exists():
        if dst_dir.is_dir() and (dst_dir / _MANAGED_COPY_MARKER).is_file():
            shutil.rmtree(dst_dir)
        else:
            return False

    try:
        os.symlink(str(src_dir), str(dst_dir), target_is_directory=True)
        return True
    except OSError:
        if src_dir.is_dir():
            shutil.copytree(src_dir, dst_dir)
            (dst_dir / _MANAGED_COPY_MARKER).write_text("codex-context-handoff\n", encoding="utf-8")
            return True
        return False


def _unlink_skill_if_owned(
    src_dir: Path,
    dst_dir: Path,
    *,
    codex_home: Path,
    manifest: Mapping[str, Any] | None = None,
) -> bool:
    if dst_dir.is_symlink():
        if _is_owned_symlink(dst_dir, src_dir, codex_home=codex_home, manifest=manifest):
            dst_dir.unlink(missing_ok=True)
            return True
        return False
    if dst_dir.is_dir() and (dst_dir / _MANAGED_COPY_MARKER).is_file():
        shutil.rmtree(dst_dir, ignore_errors=True)
        return True
    return False


def install_global(
    codex_home: Path,
    plugin_root: Path,
    *,
    python_executable: str = sys.executable,
    migrate_from: Sequence[str | Path] = (),
    adopt_legacy: bool = False,
) -> dict[str, Any]:
    resolved_home = Path(codex_home).expanduser().resolve()
    resolved_plugin = Path(plugin_root).expanduser().resolve()
    script_path = (resolved_plugin / "bin" / "codex-handoff").resolve()
    manifest = _load_install_manifest(resolved_home)

    hooks_file = resolved_home / "hooks.json"
    backup_file: Path | None = None
    existing_doc: dict[str, Any] = {}

    if hooks_file.is_file():
        existing_doc = _load_validated_hooks_doc(hooks_file)
        backup_file = resolved_home / "hooks.json.bak"

    if migrate_from:
        manifest = _augment_manifest_for_migration(
            manifest,
            migrate_from=migrate_from,
            adopt_roots=(),
        )

    unmanaged_hook_roots = _find_unmanaged_handoff_hook_roots(
        existing_doc,
        script_path,
        resolved_home,
        manifest,
    )
    if unmanaged_hook_roots and adopt_legacy:
        manifest = _augment_manifest_for_migration(
            manifest,
            migrate_from=(),
            adopt_roots=unmanaged_hook_roots,
        )
        unmanaged_hook_roots = []

    if unmanaged_hook_roots:
        # Refuse to append duplicate hooks or clobber unmanifested legacy installations without explicit migration
        sample_root = unmanaged_hook_roots[0]
        return {
            "ok": False,
            "partial": False,
            "migration_required": True,
            "status": "migration_conflict",
            "codex_home": str(resolved_home),
            "plugin_root": str(resolved_plugin),
            "hooks_file": str(hooks_file),
            "backup_file": str(backup_file) if (backup_file and backup_file.exists()) else None,
            "events_installed": [],
            "skills_linked": [],
            "bin_linked": False,
            "unmanaged_hook_roots": unmanaged_hook_roots,
            "skipped_conflicts": unmanaged_hook_roots,
            "migration_hint": (
                f"Detected unmanifested codex-handoff hooks from '{sample_root}'; "
                f"re-run with `--migrate-from {sample_root}` (or `--adopt-legacy`) to migrate cleanly."
            ),
        }

    hooks_map = dict(existing_doc.get("hooks") or {})

    for event in HOOK_EVENTS:
        cleaned_groups = _filter_event_groups(
            hooks_map.get(event), script_path, resolved_home, manifest=manifest
        )
        cmd_str = f'"{python_executable}" "{script_path}" hook {event}'
        cleaned_groups.append(
            {
                "hooks": [
                    {
                        "type": "command",
                        "command": cmd_str,
                        "timeout": 5,
                    }
                ]
            }
        )
        hooks_map[event] = cleaned_groups

    updated_doc = {**existing_doc, "hooks": hooks_map}
    if not hooks_file.is_file() or updated_doc != existing_doc:
        if hooks_file.is_file() and backup_file is not None and not backup_file.exists():
            shutil.copy2(hooks_file, backup_file)
        _atomic_write_general_json(hooks_file, updated_doc)

    tracked_roots = list(manifest.get("managed_plugin_roots") or [])
    tracked_roots.append(str(resolved_plugin).replace("\\", "/").rstrip("/"))
    tracked_scripts = list(manifest.get("managed_scripts") or [])
    tracked_scripts.append(str(script_path).replace("\\", "/").rstrip("/"))
    tracked_links = dict(manifest.get("managed_links") or {})

    skills_linked: list[str] = []
    skipped_conflicts: list[str] = []
    skills_root = resolved_home / "skills"
    for skill_name in SKILL_NAMES:
        src_skill = resolved_plugin / "skills" / skill_name
        dst_skill = skills_root / skill_name
        dst_key = str(dst_skill).replace("\\", "/").rstrip("/")
        if _link_or_copy_skill(src_skill, dst_skill, codex_home=resolved_home, manifest=manifest):
            skills_linked.append(skill_name)
            tracked_links[dst_key] = str(src_skill).replace("\\", "/").rstrip("/")
        else:
            skipped_conflicts.append(str(dst_skill))
            tracked_links.pop(dst_key, None)

    # Also provide <codex_home>/bin/codex-handoff symlink (or managed Python shim fallback)
    bin_link = resolved_home / "bin" / "codex-handoff"
    bin_key = str(bin_link).replace("\\", "/").rstrip("/")
    bin_linked = False
    try:
        bin_link.parent.mkdir(parents=True, exist_ok=True)
        can_manage_bin = False
        if bin_link.is_symlink():
            if _is_owned_symlink(bin_link, script_path, codex_home=resolved_home, manifest=manifest):
                bin_link.unlink()
                can_manage_bin = True
            else:
                skipped_conflicts.append(str(bin_link))
                tracked_links.pop(bin_key, None)
        elif bin_link.exists():
            if bin_link.is_file():
                try:
                    if _MANAGED_BIN_SHIM_MARKER in bin_link.read_text(encoding="utf-8", errors="replace"):
                        bin_link.unlink()
                        can_manage_bin = True
                    else:
                        skipped_conflicts.append(str(bin_link))
                        tracked_links.pop(bin_key, None)
                except OSError:
                    skipped_conflicts.append(str(bin_link))
                    tracked_links.pop(bin_key, None)
            else:
                skipped_conflicts.append(str(bin_link))
                tracked_links.pop(bin_key, None)
        else:
            can_manage_bin = True

        if can_manage_bin and not bin_link.exists() and not bin_link.is_symlink():
            try:
                os.symlink(str(script_path), str(bin_link))
                bin_linked = True
            except OSError:
                shim_body = (
                    "#!/usr/bin/env python3\n"
                    f"{_MANAGED_BIN_SHIM_MARKER}\n"
                    "import runpy\n"
                    f"runpy.run_path({str(script_path)!r}, run_name='__main__')\n"
                )
                bin_link.write_text(shim_body, encoding="utf-8")
                if os.name != "nt":
                    try:
                        os.chmod(bin_link, 0o755)
                    except OSError:
                        pass
                bin_linked = True
            if bin_linked:
                tracked_links[bin_key] = str(script_path).replace("\\", "/").rstrip("/")

        if os.name == "nt":
            cmd_link = resolved_home / "bin" / "codex-handoff.cmd"
            cmd_key = _clean_norm_slash(str(cmd_link))
            can_manage_cmd = not cmd_link.exists()
            if cmd_link.is_file() and not cmd_link.is_symlink():
                try:
                    if _MANAGED_CMD_SHIM_MARKER in cmd_link.read_text(encoding="utf-8", errors="replace"):
                        can_manage_cmd = True
                    else:
                        skipped_conflicts.append(str(cmd_link))
                except OSError:
                    skipped_conflicts.append(str(cmd_link))
            if can_manage_cmd:
                cmd_body = (
                    "@echo off\r\n"
                    f"{_MANAGED_CMD_SHIM_MARKER}\r\n"
                    f'"{python_executable}" -X utf8 "{script_path}" %*\r\n'
                )
                cmd_link.write_text(cmd_body, encoding="utf-8")
                tracked_links[cmd_key] = _clean_norm_slash(str(script_path))
    except OSError:
        skipped_conflicts.append(str(bin_link))

    try:
        _save_install_manifest(
            resolved_home,
            roots=tracked_roots,
            scripts=tracked_scripts,
            links=tracked_links,
        )
    except OSError:
        pass

    has_conflicts = len(skipped_conflicts) > 0
    return {
        "ok": not has_conflicts,
        "partial": has_conflicts,
        "status": "partial" if has_conflicts else "installed",
        "codex_home": str(resolved_home),
        "plugin_root": str(resolved_plugin),
        "hooks_file": str(hooks_file),
        "backup_file": str(backup_file) if (backup_file and backup_file.exists()) else None,
        "events_installed": list(HOOK_EVENTS),
        "skills_linked": skills_linked,
        "bin_linked": bin_linked,
        "skipped_conflicts": skipped_conflicts,
    }


def uninstall_global(
    codex_home: Path,
    plugin_root: Path,
    *,
    migrate_from: Sequence[str | Path] = (),
    adopt_legacy: bool = False,
) -> dict[str, Any]:
    resolved_home = Path(codex_home).expanduser().resolve()
    resolved_plugin = Path(plugin_root).expanduser().resolve()
    script_path = (resolved_plugin / "bin" / "codex-handoff").resolve()
    manifest = _load_install_manifest(resolved_home)
    if migrate_from:
        manifest = _augment_manifest_for_migration(
            manifest,
            migrate_from=migrate_from,
            adopt_roots=(),
        )

    hooks_file = resolved_home / "hooks.json"
    backup_file: Path | None = None
    events_cleaned: list[str] = []
    remaining_unmanaged_roots: list[str] = []

    if hooks_file.is_file():
        doc = _load_validated_hooks_doc(hooks_file)
        if adopt_legacy:
            legacy_roots = _find_unmanaged_handoff_hook_roots(
                doc, script_path, resolved_home, manifest
            )
            if legacy_roots:
                manifest = _augment_manifest_for_migration(
                    manifest, migrate_from=(), adopt_roots=legacy_roots
                )
        backup_file = resolved_home / "hooks.json.bak"
        if isinstance(doc.get("hooks"), dict):
            hooks_map = dict(doc["hooks"])
            for event in HOOK_EVENTS:
                if event in hooks_map:
                    orig_groups = hooks_map.get(event)
                    filtered = _filter_event_groups(
                        orig_groups, script_path, resolved_home, manifest=manifest
                    )
                    if filtered != orig_groups:
                        events_cleaned.append(event)
                    if filtered:
                        hooks_map[event] = filtered
                    else:
                        hooks_map.pop(event, None)
            updated_doc = {**doc, "hooks": hooks_map}
            if updated_doc != doc:
                if not backup_file.exists():
                    shutil.copy2(hooks_file, backup_file)
                _atomic_write_general_json(hooks_file, updated_doc)
            remaining_unmanaged_roots = _find_unmanaged_handoff_hook_roots(
                updated_doc, script_path, resolved_home, manifest
            )

    skills_unlinked: list[str] = []
    skills_root = resolved_home / "skills"
    for skill_name in SKILL_NAMES:
        src_skill = resolved_plugin / "skills" / skill_name
        dst_skill = skills_root / skill_name
        if _unlink_skill_if_owned(src_skill, dst_skill, codex_home=resolved_home, manifest=manifest):
            skills_unlinked.append(skill_name)

    bin_link = resolved_home / "bin" / "codex-handoff"
    if bin_link.is_symlink():
        if _is_owned_symlink(bin_link, script_path, codex_home=resolved_home, manifest=manifest):
            bin_link.unlink(missing_ok=True)
    elif bin_link.is_file():
        try:
            if _MANAGED_BIN_SHIM_MARKER in bin_link.read_text(encoding="utf-8", errors="replace"):
                bin_link.unlink(missing_ok=True)
        except OSError:
            pass

    cmd_link = resolved_home / "bin" / "codex-handoff.cmd"
    if cmd_link.is_file() and not cmd_link.is_symlink():
        try:
            if _MANAGED_CMD_SHIM_MARKER in cmd_link.read_text(encoding="utf-8", errors="replace"):
                cmd_link.unlink(missing_ok=True)
        except OSError:
            pass

    manifest_file = resolved_home / _INSTALL_MANIFEST_NAME
    if not manifest_file.is_symlink() and manifest_file.is_file():
        try:
            manifest_file.unlink(missing_ok=True)
        except OSError:
            pass

    has_unmanaged = len(remaining_unmanaged_roots) > 0
    result: dict[str, Any] = {
        "ok": not has_unmanaged,
        "migration_required": has_unmanaged,
        "status": "migration_conflict" if has_unmanaged else "uninstalled",
        "codex_home": str(resolved_home),
        "hooks_file": str(hooks_file),
        "backup_file": str(backup_file) if (backup_file and backup_file.exists()) else None,
        "events_cleaned": events_cleaned,
        "skills_unlinked": skills_unlinked,
    }
    if remaining_unmanaged_roots:
        result["unmanaged_hook_roots"] = remaining_unmanaged_roots
        result["migration_hint"] = (
            f"Unmanifested codex-handoff hooks remain from '{remaining_unmanaged_roots[0]}'; "
            f"re-run `uninstall --migrate-from {remaining_unmanaged_roots[0]}` (or `--adopt-legacy`) to remove them."
        )
    return result


def _parse_codex_hooks_flag(config_toml_path: Path) -> bool | None:
    if not config_toml_path.is_file():
        return None
    try:
        text = config_toml_path.read_text(encoding="utf-8", errors="replace")
    except OSError:
        return None
    m = re.search(r"(?m)^\s*(?:codex_hooks|hooks)\s*=\s*(true|false)\b", text, re.IGNORECASE)
    if not m:
        return None
    return m.group(1).lower() == "true"


def run_doctor(
    codex_home: Path,
    data_dir: Path,
    *,
    fix_permissions: bool = False,
    workspace_roots: Sequence[str | Path] = (),
) -> dict[str, Any]:
    resolved_home = Path(codex_home).expanduser().resolve()
    if fix_permissions:
        resolved_data = validate_data_dir_safety(
            data_dir,
            workspace_roots=workspace_roots,
            require_managed_if_nonempty=True,
        )
    else:
        try:
            resolved_data = validate_data_dir_safety(
                data_dir,
                workspace_roots=workspace_roots,
                require_managed_if_nonempty=True,
            )
        except ValueError as exc:
            resolved_data = Path(data_dir).expanduser().resolve()
            return {
                "ok": True,
                "healthy": False,
                "codex_home": str(resolved_home),
                "data_dir": str(resolved_data),
                "data_dir_exists": resolved_data.exists(),
                "codex_hooks_enabled": _parse_codex_hooks_flag(resolved_home / "config.toml"),
                "hooks_installed_events": [],
                "writable_root_configured": False,
                "loose_permissions": [f"unmanaged_data_dir: {exc}"],
                "permissions_fixed": 0,
                "writable_roots_toml": "",
                "default_rules_snippet": "",
            }

    loose_permissions: list[str] = []
    permissions_fixed = 0

    if fix_permissions and not resolved_data.exists():
        ensure_secure_dir(resolved_data, workspace_roots=workspace_roots)

    if resolved_data.exists() and os.name != "nt":
        if fix_permissions:
            ensure_secure_dir(resolved_data, workspace_roots=workspace_roots)
        managed_dirs, managed_files = iter_managed_data_paths(resolved_data)
        targets: list[tuple[Path, int, str]] = [
            *((d, 0o700, "dir") for d in managed_dirs),
            *((f, 0o600, "file") for f in managed_files),
        ]
        for entry, expected_mode, kind in targets:
            try:
                st = os.lstat(entry)
            except OSError:
                continue
            if stat.S_ISLNK(st.st_mode):
                continue
            imode = stat.S_IMODE(st.st_mode)
            if imode != expected_mode:
                if fix_permissions:
                    try:
                        os.chmod(entry, expected_mode)
                    except OSError:
                        pass
                try:
                    post_st = os.lstat(entry)
                    post_mode = stat.S_IMODE(post_st.st_mode)
                except OSError:
                    post_mode = imode
                if post_mode == expected_mode and fix_permissions:
                    permissions_fixed += 1
                elif post_mode != expected_mode:
                    loose_permissions.append(
                        f"{kind} {entry} has mode {oct(post_mode)} (expected {oct(expected_mode)})"
                    )

    cfg_path = resolved_home / "config.toml"
    codex_hooks_flag = _parse_codex_hooks_flag(cfg_path)
    writable_root_configured = False
    if cfg_path.is_file():
        try:
            cfg_text = cfg_path.read_text(encoding="utf-8", errors="replace")
            if str(resolved_data) in cfg_text and "writable_roots" in cfg_text:
                writable_root_configured = True
        except OSError:
            pass

    installed_events = installed_global_hook_events(resolved_home)

    plugin_root_dir = resolve_plugin_root()
    escaped_data = str(resolved_data).replace("\\", "\\\\")
    escaped_cli = str((plugin_root_dir / "bin" / "codex-handoff").resolve()).replace("\\", "\\\\")
    writable_roots_toml = (
        "[sandbox_workspace_write]\n"
        f'writable_roots = ["{escaped_data}"]\n'
    )
    rule_lines = [
        "# Optional ~/.codex/rules/default.rules narrow allow rule:",
        f'prefix_rule(pattern=["python3", "{escaped_cli}"], decision="allow")',
    ]
    for sname in SKILL_NAMES:
        plugin_skill_rel = plugin_root_dir / "skills" / sname / ".." / ".." / "bin" / "codex-handoff"
        if (plugin_root_dir / "skills" / sname).exists():
            escaped_plugin_rel = str(plugin_skill_rel).replace("\\", "\\\\")
            rule_lines.append(
                f'prefix_rule(pattern=["python3", "{escaped_plugin_rel}"], decision="allow")'
            )
    home_bin_cli = resolved_home / "bin" / "codex-handoff"
    if home_bin_cli.exists() or home_bin_cli.is_symlink():
        escaped_home_bin = str(home_bin_cli).replace("\\", "\\\\")
        if escaped_home_bin != escaped_cli:
            rule_lines.append(
                f'prefix_rule(pattern=["python3", "{escaped_home_bin}"], decision="allow")'
            )
        for sname in SKILL_NAMES:
            skill_rel_cli = resolved_home / "skills" / sname / ".." / ".." / "bin" / "codex-handoff"
            if (resolved_home / "skills" / sname).exists() or (
                resolved_home / "skills" / sname
            ).is_symlink():
                escaped_skill_rel = str(skill_rel_cli).replace("\\", "\\\\")
                rule_lines.append(
                    f'prefix_rule(pattern=["python3", "{escaped_skill_rel}"], decision="allow")'
                )
    default_rules_snippet = "\n".join(rule_lines) + "\n"

    return {
        "ok": True,
        "healthy": len(loose_permissions) == 0,
        "codex_home": str(resolved_home),
        "data_dir": str(resolved_data),
        "data_dir_exists": resolved_data.exists(),
        "codex_hooks_enabled": codex_hooks_flag,
        "hooks_installed_events": installed_events,
        "writable_root_configured": writable_root_configured,
        "loose_permissions": loose_permissions,
        "permissions_fixed": permissions_fixed,
        "writable_roots_toml": writable_roots_toml,
        "default_rules_snippet": default_rules_snippet,
    }

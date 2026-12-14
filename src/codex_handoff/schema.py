"""Tiered JSON schema validation with lenient normalization and single-pass error reporting."""

from __future__ import annotations

import re
from typing import Any, Mapping

from codex_handoff.paths import is_valid_workspace_id
from codex_handoff.redact import redact_secrets, sanitize_cognition_text

VALID_PACKET_STATUSES = (
    "draft",
    "pending",
    "leased",
    "consumed",
    "backup",
    "superseded",
    "cancelled",
    "archived_orphan",
)

VALID_WIP_STATES = ("ready_to_verify", "in_progress", "temporary_debug")
_HANDOFF_ID_RE = re.compile(r"^hf-[0-9a-f]{6}$")


class SchemaValidationError(ValueError):
    """Raised when packet or cognition schema validation fails."""

    def __init__(self, errors: list[str]) -> None:
        self.errors = list(errors)
        joined = "; ".join(self.errors)
        super().__init__(f"Schema validation failed ({len(self.errors)} errors): {joined}")


def _clean_str(val: Any, *, allow_newlines: bool = False) -> str | None:
    if not isinstance(val, str):
        return None
    return sanitize_cognition_text(val, allow_newlines=allow_newlines)


def _lenient_title(raw_title: str, max_len: int = 80) -> str:
    single_line = redact_secrets(sanitize_cognition_text(raw_title, allow_newlines=False))
    if len(single_line) <= max_len:
        return single_line
    return single_line[: max_len - 3] + "..."


def validate_and_normalize_cognition(raw: Mapping[str, Any]) -> dict[str, Any]:
    errors: list[str] = []
    if not isinstance(raw, Mapping):
        raise SchemaValidationError(["cognition must be a JSON object"])

    title_raw = _clean_str(raw.get("title"))
    title = ""
    if not title_raw:
        errors.append("title: required non-empty string")
    else:
        title = _lenient_title(title_raw, max_len=80)

    goal_raw = _clean_str(raw.get("goal"), allow_newlines=True)
    if not goal_raw:
        errors.append("goal: required non-empty string stating task objective and acceptance criteria")

    vp_raw = raw.get("verified_progress")
    verified_progress: list[dict[str, str]] = []
    if not isinstance(vp_raw, list):
        errors.append("verified_progress: required list of {summary, evidence} objects (may be [])")
    else:
        for idx, item in enumerate(vp_raw):
            if not isinstance(item, Mapping):
                errors.append(f"verified_progress[{idx}]: must be an object with summary and evidence")
                continue
            summary = _clean_str(item.get("summary"))
            evidence = _clean_str(item.get("evidence"))
            if not summary:
                errors.append(f"verified_progress[{idx}].summary: required non-empty string")
            if not evidence:
                errors.append(
                    f"verified_progress[{idx}].evidence: required non-empty concrete evidence "
                    "(file path, command output, or commit; move unverified guesses to open_hypotheses)"
                )
            if summary and evidence:
                verified_progress.append({"summary": summary, "evidence": evidence})

    wip_raw = raw.get("wip_changes", [])
    wip_changes: list[dict[str, str]] = []
    if wip_raw is None:
        wip_raw = []
    if not isinstance(wip_raw, list):
        errors.append("wip_changes: must be a list of {path, state, summary} objects")
    else:
        for idx, item in enumerate(wip_raw):
            if not isinstance(item, Mapping):
                errors.append(f"wip_changes[{idx}]: must be an object with path, state, summary")
                continue
            p = _clean_str(item.get("path"))
            st = _clean_str(item.get("state"))
            sm = _clean_str(item.get("summary"))
            if not p:
                errors.append(f"wip_changes[{idx}].path: required non-empty string")
            if st not in VALID_WIP_STATES:
                errors.append(
                    f"wip_changes[{idx}].state: must be one of {list(VALID_WIP_STATES)}"
                )
            if not sm:
                errors.append(f"wip_changes[{idx}].summary: required non-empty string")
            if p and st in VALID_WIP_STATES and sm:
                wip_changes.append({"path": p, "state": st, "summary": sm})

    def _check_str_list(field: str, *, required_non_empty: bool = False) -> list[str]:
        val = raw.get(field, [] if not required_non_empty else None)
        if val is None and not required_non_empty:
            return []
        if not isinstance(val, list):
            errors.append(f"{field}: must be a list of non-empty strings")
            return []
        out: list[str] = []
        for idx, entry in enumerate(val):
            s = _clean_str(entry)
            if not s:
                errors.append(f"{field}[{idx}]: must be a non-empty string")
            else:
                out.append(s)
        if required_non_empty and not out:
            errors.append(f"{field}: required non-empty list (at least 1 actionable step)")
        return out

    open_hypotheses = _check_str_list("open_hypotheses", required_non_empty=False)

    de_raw = raw.get("dead_ends", [])
    if de_raw is None:
        de_raw = []
    dead_ends: list[dict[str, str]] = []
    if not isinstance(de_raw, list):
        errors.append("dead_ends: must be a list of {attempt, why_failed} objects")
    else:
        for idx, item in enumerate(de_raw):
            if not isinstance(item, Mapping):
                errors.append(f"dead_ends[{idx}]: must be an object with attempt and why_failed")
                continue
            attempt = _clean_str(item.get("attempt"))
            why = _clean_str(item.get("why_failed"))
            if not attempt:
                errors.append(f"dead_ends[{idx}].attempt: required non-empty string")
            if not why:
                errors.append(f"dead_ends[{idx}].why_failed: required non-empty string")
            if attempt and why:
                dead_ends.append({"attempt": attempt, "why_failed": why})

    constraints = _check_str_list("constraints", required_non_empty=False)
    next_steps = _check_str_list("next_steps", required_non_empty=True)

    if errors:
        raise SchemaValidationError(errors)

    return {
        "title": title,
        "goal": goal_raw or "",
        "verified_progress": verified_progress,
        "wip_changes": wip_changes,
        "open_hypotheses": open_hypotheses,
        "dead_ends": dead_ends,
        "constraints": constraints,
        "next_steps": next_steps,
    }


def validate_backup_context(raw: Mapping[str, Any]) -> dict[str, Any]:
    if not isinstance(raw, Mapping):
        raise SchemaValidationError(["backup_context must be a JSON object"])
    errors: list[str] = []
    title_raw = _clean_str(raw.get("title")) or "[压缩前快照] 自动逃生备份"
    title = _lenient_title(title_raw, max_len=80)

    initial_prompt = _clean_str(raw.get("initial_user_prompt") or "") or ""
    last_assistant = _clean_str(raw.get("last_assistant_excerpt") or "") or ""

    recent_prompts_raw = raw.get("recent_user_prompts", [])
    recent_prompts: list[str] = []
    if not isinstance(recent_prompts_raw, list):
        errors.append("backup_context.recent_user_prompts: must be a list of strings")
    else:
        recent_prompts = [
            cleaned
            for s in recent_prompts_raw
            if isinstance(s, str) and (cleaned := _clean_str(s))
        ]

    recent_cmds_raw = raw.get("recent_commands", [])
    recent_cmds: list[str] = []
    if not isinstance(recent_cmds_raw, list):
        errors.append("backup_context.recent_commands: must be a list of strings")
    else:
        recent_cmds = [
            cleaned
            for s in recent_cmds_raw
            if isinstance(s, str) and (cleaned := _clean_str(s))
        ]

    if errors:
        raise SchemaValidationError(errors)

    return {
        "title": title,
        "initial_user_prompt": initial_prompt,
        "recent_user_prompts": recent_prompts,
        "last_assistant_excerpt": last_assistant,
        "recent_commands": recent_cmds,
    }


def validate_packet_record(record: Mapping[str, Any]) -> dict[str, Any]:
    if not isinstance(record, Mapping):
        raise SchemaValidationError(["packet record must be a JSON object"])

    errors: list[str] = []
    hid = _clean_str(record.get("handoff_id"))
    if not hid or not _HANDOFF_ID_RE.match(hid.lower()):
        errors.append("handoff_id: must match 'hf-<6 hex chars>'")

    status = _clean_str(record.get("status"))
    if status not in VALID_PACKET_STATUSES:
        errors.append(f"status: must be one of {list(VALID_PACKET_STATUSES)}")

    ws_id = _clean_str(record.get("workspace_id"))
    if not ws_id or not is_valid_workspace_id(ws_id):
        errors.append("workspace_id: required valid workspace identifier '<slug>-<12 hex>'")

    hard_facts = record.get("hard_facts")
    if not isinstance(hard_facts, Mapping):
        errors.append("hard_facts: required object")

    out = dict(record)
    if hid:
        out["handoff_id"] = hid.lower()

    if status in ("pending", "leased", "consumed", "superseded", "cancelled", "archived_orphan"):
        cognition_raw = record.get("cognition")
        if not isinstance(cognition_raw, Mapping):
            errors.append(f"cognition: required object when status is '{status}'")
        else:
            try:
                out["cognition"] = validate_and_normalize_cognition(cognition_raw)
            except SchemaValidationError as exc:
                errors.extend(exc.errors)
    elif status == "backup":
        out["cognition"] = None
        bc_raw = record.get("backup_context")
        if not isinstance(bc_raw, Mapping):
            errors.append("backup_context: required object when status is 'backup'")
        else:
            try:
                out["backup_context"] = validate_backup_context(bc_raw)
            except SchemaValidationError as exc:
                errors.extend(exc.errors)
    elif status == "draft":
        if record.get("cognition") is not None:
            try:
                out["cognition"] = validate_and_normalize_cognition(record["cognition"])
            except SchemaValidationError as exc:
                errors.extend(exc.errors)

    if errors:
        raise SchemaValidationError(errors)
    return out

---
name: handoff-pack
description: Use when the user asks to pack, save, checkpoint, or hand off the current Codex conversation context into a fresh session (or before /clear or context compaction), or confirms a context-pressure handoff advisory.
---

# Codex Lossless Context Handoff — Pack (`handoff-pack`)

## CLI Path Resolution

Locate the directory `<skill_dir>` containing this `SKILL.md` (provided by Codex in `<skill><path>...</path></skill>`). Always invoke the bundled CLI via `python3` using its relative path `"<skill_dir>/../../bin/codex-handoff"` — never assume `codex-handoff` is on `$PATH` and never write any temporary files inside the user's project workspace.

## Non-Negotiable Rules

1. **Zero workspace pollution**: Never write draft JSON or scratch files into `$PWD`. All state lives exclusively in `$PLUGIN_DATA`.
2. **Evidence separation**: Every entry in `verified_progress` MUST include a concrete non-empty `evidence` string (test output, file path + line/symbol, or commit SHA). Any unverified idea or partial check MUST go into `open_hypotheses`, never `verified_progress`.
3. **Single-quoted Heredoc only**: Always pass JSON via `<<'HANDOFF_EOF'` (single-quoted delimiter). Never pipe `echo` or `printf` output into stdin and never use an unquoted `<<HANDOFF_EOF` delimiter, which corrupts or executes backticks and `$VAR` inside code identifiers.
4. **Sandbox escalation for `$PLUGIN_DATA` writes**: Under Codex's default `workspace-write` kernel sandbox, writing outside `$PWD` into `$PLUGIN_DATA` requires escalated permissions (`require_escalated` / `with_escalated_permissions=true`) unless the user configured `writable_roots`. Request escalation on `pack` / `commit`; if a command exits `3` with `HANDOFF_SANDBOX_WRITE_BLOCKED`, immediately re-run with escalated permissions explaining why `$PLUGIN_DATA` write access is needed.

## Workflow

### 1. Optional Read-Only Preview (When Unsure of Current Git / Transcript State)

`prepare --preview` is 100% read-only (needs no sandbox escalation):

```bash
python3 "<skill_dir>/../../bin/codex-handoff" prepare --cwd "$PWD" --preview --json
```

If upgrading a `PreCompact` escape snapshot (`hf-xxxxxx`) into a full validated packet, pass `--from-backup hf-xxxxxx` to both `prepare --preview` and `pack` (so `cloned_from_backup_id` lineage is preserved).

### 2. Single-Step Atomic Pack (Preferred — 1 External Write)

Synthesize the structured cognition object and run `pack --stdin --json` (requesting sandbox escalation if outside `writable_roots`):

```bash
python3 "<skill_dir>/../../bin/codex-handoff" pack --cwd "$PWD" --stdin --json <<'HANDOFF_EOF'
{
  "title": "简明任务标题（80字内，超长自动安全截断）",
  "goal": "任务总目标与明确可验证的验收标准",
  "verified_progress": [
    {
      "summary": "已完成并验证的事项",
      "evidence": "具体验证证据（如 python3 -m unittest ... 18/18 OK 或 commit abc1234）"
    }
  ],
  "wip_changes": [
    {
      "path": "src/example.py",
      "state": "in_progress",
      "summary": "未提交修改的当前完成度与意图（ready_to_verify | in_progress | temporary_debug）"
    }
  ],
  "open_hypotheses": [
    "尚未证实的猜想或待排查点"
  ],
  "dead_ends": [
    {
      "attempt": "已尝试并排除的死胡同方案",
      "why_failed": "失败的具体技术原因，防止新会话重复踩坑"
    }
  ],
  "constraints": [
    "用户声明的红线约束与架构不变量"
  ],
  "next_steps": [
    "新会话接手后的第一步可执行动作",
    "后续验证步骤"
  ]
}
HANDOFF_EOF
```

- If `pack` exits `2` (`HANDOFF_SCHEMA_VALIDATION_ERROR`), fix **all** reported `errors` in one pass and re-run.

### 3. Honest Receipt Reporting

Inspect the JSON receipt returned by `pack`:

1. If `auto_inject_ready` is `false` (another session left an unconsumed packet on the same branch), tell the user which `conflicting_pending` packet exists and ask whether to archive it via:
   ```bash
   python3 "<skill_dir>/../../bin/codex-handoff" commit --cwd "$PWD" --id <handoff_id> --supersede --json
   ```
2. **Only when BOTH `hook_runtime_active == true` AND `auto_inject_ready == true`**: tell the user they can simply open a fresh Codex session on the same branch (or run `/clear`) for automatic full injection, and also show the fallback short token **`接力 <handoff_id>`**.
3. **Whenever `hook_runtime_active == false` or `auto_inject_ready == false`**: highlight **`接力 <handoff_id>`** as the **primary** action to paste into the new session. Never promise automatic injection when lifecycle Hooks are inactive.

---
name: handoff-resume
description: Use when the user pastes a handoff token like "接力 hf-xxxxxx" or "resume hf-xxxxxx", asks to resume/claim a saved Codex context handoff or PreCompact backup snapshot, or starts a session asking to load pending handoff context.
---

# Codex Lossless Context Handoff — Resume (`handoff-resume`)

## CLI Path Resolution

Locate `<skill_dir>` containing this `SKILL.md` and invoke `"<skill_dir>/../../bin/codex-handoff"` via `python3`.

## When to Call `claim` vs Rely on Already-Injected Hook Context

1. **Already auto-injected via `SessionStart` Hook**: If `[Codex Context Handoff hf-xxxxxx ...]` is ALREADY present in this session's system/hook context and matches the user's requested ID (or the user simply said "继续"), do **not** re-run `claim` — proceed directly to **Adaptive First-Turn Intake** below.
2. **Explicit short token or non-Hook host**: When the packet is not yet in context (or the user explicitly pasted `接力 hf-xxxxxx` / `--reclaim`), run `claim` (requesting sandbox escalation if `HANDOFF_SANDBOX_WRITE_BLOCKED` occurs when updating status to `consumed`):

```bash
python3 "<skill_dir>/../../bin/codex-handoff" claim hf-xxxxxx --cwd "$PWD"
```

- Omit `hf-xxxxxx` (`claim --cwd "$PWD"`) if the user asked to resume without an ID; it automatically selects the current branch's active packet.
- Pass `--reclaim` if the user wants to re-load an already `consumed`, `superseded`, `cancelled`, `archived_orphan`, or actively `leased` packet.
- **Cross-workspace safety**: Sibling `git worktree` checkouts and parent/child Git submodules are allowed automatically. Unrelated repositories fail with `HANDOFF_CROSS_WORKSPACE_BLOCKED` naming the packet's original path — confirm with the user before passing `--allow-cross-workspace`.

## Adaptive First-Turn Intake Protocol

Once the handoff Markdown is loaded (either via `SessionStart` auto-injection or `claim`):

1. **Workspace Drift Gate**: If `[⚠️ WORKSPACE DRIFT DETECTED]` appears at the top of the packet, run `git status --short` and `git diff` on the drifted files **before** modifying any of them.
2. **Backup Snapshot Gate (`status: backup`)**: If the packet is a `[BACKUP ESCAPE SNAPSHOT — 无已验证结论]`, treat all excerpts as unverified raw history, inspect `git status` / `git diff` on disk first, and confirm the next step with the user (or offer to upgrade it via `handoff-pack`).
3. **Response Mode by User Intent**:
   - **Pure resume wakeup** (user only said `"继续"`, `"resume"`, or pasted `"接力 hf-xxxxxx"`): output a **3–5 line concise intake card** covering:
     1. Claimed packet ID, relative age, and overall Goal;
     2. Branch / working-tree alignment (or detected drift);
     3. The immediate first action from `Next Steps` — and begin executing it.
   - **Direct concrete instruction** (user already gave a specific coding/debugging task in the first message): absorb the handoff context silently and execute the user's instruction directly without redundant boilerplate summary.

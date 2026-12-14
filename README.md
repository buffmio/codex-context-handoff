<div align="center">
  <img src="./assets/icon.svg" alt="Codex Context Handoff" width="56" height="56" />
  <h3>Codex Context Handoff</h3>
  <p>面向 OpenAI Codex 的跨会话上下文交接与状态恢复插件<br/>适用于 Codex CLI、VS Code 扩展与桌面端应用，在切换新会话、执行 <code>/clear</code> 或触发上下文压缩时，完整延续开发进度、验证结果与工作区状态。</p>
  <p>
    <img src="https://img.shields.io/badge/Python-%3E%3D3.10-3776AB?logo=python&logoColor=white" alt="Python >= 3.10" />
    <img src="https://img.shields.io/badge/Dependencies-None-success" alt="零第三方依赖" />
    <img src="https://img.shields.io/badge/Platform-CLI%20%7C%20VS%20Code%20%7C%20Desktop-007AFF" alt="多端支持" />
    <img src="https://img.shields.io/badge/License-MIT-black" alt="MIT License" />
  </p>
</div>

---

### 项目简介

在使用 OpenAI Codex 处理长周期或跨文件开发任务时，随着对话轮次增加，上下文窗口会逐步趋于饱和，前期排查产生的报错输出也会降低后续推理准确度；而在跨天开发或手动开启新窗口时，通常需要重新交代任务目标、未提交代码意图以及已尝试过的方案。

**Codex Context Handoff** 通过按需技能（Skills）、生命周期钩子（Hooks）与命令行工具（CLI）协同工作，在当前会话中监测上下文水位、自动采集 Git 工作区状态与近期执行记录，并生成结构化的交接文档，使新会话能够直接在此基础上衔接后续开发。

---

### 核心功能

#### 1. 上下文水位与连续报错监测提醒
- **上下文占用预警**：在每轮提问时增量扫描会话日志，当上下文窗口占用率达到 `75%`（预警）或 `88%`（临界）时（无 Token 统计字段时自动按会话净增长字节数回退估算），会在不中断当前任务的前提下温和提示用户可将进度打包交接至新会话。
- **连续试错识别**：当会话进入成熟阶段且连续发生多次工具硬错误或同一命令反复执行失败时（自动豁免 `rg`、`grep`、`git diff` 等常规探测命令的非零返回码，并内置 5 轮冷却期防止重复提醒），自动建议切换到干净会话继续排查。

#### 2. Git 工作区自动采集与严格进展核验
- **工作区与会话摘要采集**：自动读取当前 Git 分支、`HEAD` 提交、`rebase / merge / cherry-pick` 进行态、暂存区/工作区/未跟踪文件列表、`diff` 改动摘要，以及近期执行的关键命令与涉及的文件路径。
- **区分事实与推测**：交接文档包含总体目标（`goal`）、已验证进展（`verified_progress`）、未提交修改说明（`wip_changes`）、待确认假设（`open_hypotheses`）、已排除方案（`dead_ends`）、活跃约束（`constraints`）与下一步计划（`next_steps`）。其中每条“已验证进展”必须附带测试结果、代码位置或提交记录等具体依据，未经证实的想法只能归入“待确认假设”，防止错误假设在跨会话时被当作既定结论。

#### 3. 自动载入、两阶段消费确认与口令恢复
- **同分支自动载入**：启用生命周期 Hooks 后，在同一工作区、同一 Git 分支且 `HEAD` 一致的情况下新建会话或执行 `/clear`，待接力的交接包将在首轮自动注入。
- **两阶段消费保护（防空窗丢失）**：交接包自动注入后首先进入“已载入待确认”（`leased`）状态，仅在用户发出首条真实消息后才标记为“已消费”（`consumed`）。若新窗口打开后未发言即关闭，或在发言前切换分支并执行 `/clear`，租约会自动释放归还，确保下一个有效会话仍可正常载入。
- **手动口令恢复**：在未启用 Hooks 的客户端环境或需要指定历史交接包时，只需在新会话中输入 `接力 <交接包ID>`（例如 `接力 hf-8f3c2a`）即可载入。

#### 4. 首轮自适应衔接模式
- **纯恢复模式**：新会话首句仅输入“继续”、“恢复”或 `接力 <ID>` 时，模型会先核对 `git status` / `git diff`，输出 3–5 行简明接管摘要（交接包 ID、分支状态核对结果与首项行动），随后继续推进。
- **带指令直推模式**：新会话首句已给出明确开发需求时，模型将静默吸收交接包中的全部背景与约束并直接执行任务，不重复输出冗余摘要。

#### 5. 外部改动检测、多包防冲突与跨分支提醒
- **工作区外部变更告警**：打包后若本地未提交文件、所在分支、`HEAD` 提交或 Git 进行态发生外部改动，载入时会在顶部自动附加 `[⚠️ WORKSPACE DRIFT DETECTED]` 提醒及变更清单，要求模型修改相关文件前先运行 `git diff` 核实最新代码。
- **多包冲突保护与覆盖归档**：同一分支存在其他会话留下的未消费交接包时，自动暂停盲目自动注入并提示指定 ID，也可通过 `--supersede` 显式归档旧包（同一会话重复打包则自动替代旧包）。
- **其他分支单次提醒**：当仓库内其他分支存在待接力交接包时，当前分支启动会话仅做一次轻量知会，既不跨分支误载入，也不重复打扰。
- **多工作树与子模块支持**：原生支持同一仓库下的 `git worktree` 与 Git Submodule 共享认领；无关仓库之间默认隔离拦截，必要时可通过 `--allow-cross-workspace` 显式跨工作区认领。

#### 6. 原生上下文压缩前自动备份（`PreCompact`）
- 在会话触发 Codex 原生上下文压缩前，插件会自动保存一份 `backup` 备份记录（包含完整 Git 状态、初始需求、近期用户消息、最后助手回复摘录与近期命令），并在压缩完成后提示备份 ID。
- 备份记录不会占用正式待接力交接包槽位；若压缩后发现早期细节遗失，既可通过 `接力 <备份ID>` 直接查阅，也可通过 `pack --from-backup <备份ID>` 升级为正式交接包。

#### 7. 分池历史保留、孤儿归档与损坏恢复
- **三池独立保留策略**：垃圾回收（`gc`）对已消费记录（保留最近 10 份）、归档记录（已替代/已取消/孤儿记录，保留最近 15 份）与压缩前备份（保留最近 5 份）分别独立计数，高频自动压缩不会挤占正式交接历史。
- **孤儿记录自动归档**：原工作区目录已删除、原分支已删除或游离提交已不可达的未消费包会自动归档为 `archived_orphan`（尚未产生首个提交的新建空分支受保护，不会被误归档）。
- **预渲染缓存容灾**：写入遵循“预渲染 Markdown → 权威 JSON → 全局索引”三步原子顺序，即便 JSON 文件意外损坏，仍可通过 `claim <ID>` 从预渲染缓存中恢复交接文本并自动隔离损坏文件。

#### 8. 工作区零侵入、敏感信息脱敏与提示词隔离
- **工作区零侵入**：所有数据统一保存在官方插件数据目录（默认 `~/.codex/plugins/data/` 下，目录权限 `0700`、文件权限 `0600`），不在业务代码仓库内生成任何文件，并内置路径归属标记与防软链越界校验。
- **敏感信息自动脱敏**：写入与输出前先剥离终端 ANSI 转义码及不可见控制字符，再自动遮蔽 RSA/EC/OpenSSH/PGP 私钥块、HTTP `Authorization` / `Cookie` / `Digest` / `AWS4-HMAC-SHA256` 认证头、带凭据 URL、命令行敏感参数及常见平台 Token 前缀（`sk-*`、`ghp_*`、`github_pat_*`、`glpat-*`、`AKIA*`、`ASIA*`、`xox*` 等）。
- **被动数据围栏隔离**：采集自本地分支名、脏文件名、`diff` 内容与对话日志的原始文本均包裹在 `<untrusted_*>` 数据围栏内并自动转义闭合标签，防止异常文件名或日志内容干扰模型指令遵循。
- **轻量高性能**：纯 Python 3.10+ 标准库实现，无第三方依赖、无常驻进程；`SessionStart` 空载冷启动耗时 `< 30ms`，超大 JSONL 会话日志采用按行流式读取，内存占用恒定。

---

### 插件组件构成

| 组件类型 | 名称 | 作用说明 |
| :--- | :--- | :--- |
| **Skill** | `handoff-pack` | 按需触发：预览工作区状态、整理并校验交接内容、生成待接力交接包或升级压缩备份 |
| **Skill** | `handoff-resume` | 按需触发：通过 `接力 <ID>` 口令手动载入指定交接包、重读历史记录或跨工作区恢复 |
| **Hook** | `SessionStart` | 会话启动、`/clear` 或原生压缩结束时自动载入同分支待接力包，或推送压缩备份提示 |
| **Hook** | `UserPromptSubmit` | 用户首轮提问时确认交接包消费，并增量监测上下文窗口占用率与连续命令失败状态 |
| **Hook** | `PreCompact` | 触发原生上下文压缩前自动保存工作区状态与对话摘录备份，并重置监控基线 |
| **CLI** | `bin/codex-handoff` | 提供完整的打包、草稿分步提交、认领、状态查询、历史清理、全局安装与环境诊断子命令 |

---

### 环境要求与安装

- **Python**：`>= 3.10`（仅依赖标准库）
- **Git**：用于工作区与分支状态探测
- **OpenAI Codex**：CLI、VS Code 扩展或桌面端

先将本仓库克隆至本地独立目录（请勿直接放在业务代码仓库内部）：

```bash
git clone https://github.com/buffmio/codex-context-handoff.git ~/.codex-plugins/codex-context-handoff
```

#### 方式一：通过 Codex 插件管理器安装（推荐）

```bash
codex plugin marketplace add ~/.codex-plugins/codex-context-handoff
codex plugin add codex-context-handoff@codex-context-handoff-marketplace
```

#### 方式二：安装至全局 `~/.codex` 目录

适用于需要直接向 `~/.codex/hooks.json` 与 `~/.codex/skills/` 写入全局配置的环境：

```bash
# macOS / Linux
python3 ~/.codex-plugins/codex-context-handoff/bin/codex-handoff install

# Windows
~/.codex-plugins/codex-context-handoff/bin/codex-handoff.cmd install
```

安装程序会自动备份原有 `~/.codex/hooks.json` 至 `hooks.json.bak`，在保留用户已有自定义 Hook 的前提下幂等合并本插件配置（若检测到旧路径遗留配置，可按提示附加 `--migrate-from <旧路径>` 或 `--adopt-legacy` 完成迁移）。卸载时执行：

```bash
python3 ~/.codex-plugins/codex-context-handoff/bin/codex-handoff uninstall
```

---

### 使用方法

1. **主动或按提示打包交接**：在对话中直接输入“把当前进度打包交接到新会话”（或在收到上下文高水位提示后确认打包），Codex 会调用 `handoff-pack` 生成交接包并返回恢复口令（如 `接力 hf-8f3c2a`）。
2. **在新会话自动恢复**：已启用 Hooks 时，在同一仓库及分支下新开 Codex 会话或执行 `/clear`，交接包会自动载入；可直接输入“继续”查看接管摘要，或直接发送下一步开发指令。
3. **通过口令手动恢复**：未启用 Hooks、跨分支恢复或需重新查看历史记录时，在新会话中输入 `接力 hf-8f3c2a` 即可载入。
4. **查阅或升级压缩备份**：原生上下文压缩完成后，可根据提示输入 `接力 <备份ID>` 查看压缩前快照，或让 Codex 基于该备份升级生成正式交接包。

---

### 沙盒与免确认权限配置（可选）

在 Codex 默认的 `workspace-write` 沙盒策略下，会话内工具写入工作区外的插件数据目录时可能会请求一次写入授权确认。可运行内置诊断命令检查权限并输出当前机器的配置片段：

```bash
python3 ~/.codex-plugins/codex-context-handoff/bin/codex-handoff doctor --fix-permissions
```

将输出的 `writable_roots` 配置添加至 `~/.codex/config.toml`（仅开放本插件专属数据目录，无需放开整个 `~/.codex`）：

```toml
[features]
codex_hooks = true

[sandbox_workspace_write]
writable_roots = ["/Users/<username>/.codex/plugins/data/codex-context-handoff-codex-context-handoff-marketplace"]
```

如需同时免除插件 CLI 命令的执行确认，可将 `doctor` 输出的窄作用域 `prefix_rule` 规则加入 `~/.codex/rules/default.rules`：

```python
prefix_rule(
    pattern=["python3", "/Users/<username>/.codex-plugins/codex-context-handoff/bin/codex-handoff"],
    decision="allow",
)
```

---

### CLI 命令与环境变量参考

```bash
# 1. 查看当前工作区的活跃交接包、Git 分支与 Hook 运行状态
python3 bin/codex-handoff status --cwd "$PWD"

# 2. 只读预览当前工作区采集的 Git 与会话信息（--preview 不写入磁盘；去掉 --preview 则创建草稿）
python3 bin/codex-handoff prepare --cwd "$PWD" --preview --json

# 3. 单步校验并生成待接力交接包（支持 --supersede 归档同分支旧包，支持 --from-backup 升级压缩备份）
python3 bin/codex-handoff pack --cwd "$PWD" --stdin --supersede --json <<'HANDOFF_EOF'
{
  "title": "任务简明标题",
  "goal": "总体目标与验收标准",
  "verified_progress": [
    {"summary": "已完成事项说明", "evidence": "验证依据（测试结果、代码路径或提交哈希）"}
  ],
  "wip_changes": [
    {"path": "src/example.py", "state": "in_progress", "summary": "未提交修改说明"}
  ],
  "open_hypotheses": ["待进一步验证的假设"],
  "dead_ends": [
    {"attempt": "已排除的尝试方案", "why_failed": "失败或放弃的技术原因"}
  ],
  "constraints": ["必须遵守的约束条件"],
  "next_steps": ["下一步首项行动", "后续验证步骤"]
}
HANDOFF_EOF

# 4. 分步工作流：将 prepare 创建的草稿填充认知内容并正式提交（支持 --file 读取 JSON 文件）
python3 bin/codex-handoff commit --cwd "$PWD" --id hf-8f3c2a --file ./cognition.json --json

# 5. 手动认领并输出交接包内容（支持 --reclaim 重读已消费包、--allow-cross-workspace 跨工作区认领）
python3 bin/codex-handoff claim hf-8f3c2a --cwd "$PWD"

# 6. 列出当前工作区（或 --all 全部工作区）的交接记录
python3 bin/codex-handoff list --cwd "$PWD"

# 7. 取消尚未消费的待接力交接包
python3 bin/codex-handoff cancel hf-8f3c2a --cwd "$PWD"

# 8. 执行分池历史清理与孤儿记录归档（支持 --all 与 --dry-run 预览）
python3 bin/codex-handoff gc --all --dry-run

# 9. 诊断数据目录权限、Hook 安装状态并输出沙盒配置建议
python3 bin/codex-handoff doctor --cwd "$PWD"
```

#### 退出码约定

| 退出码 | 说明 |
| :---: | :--- |
| `0` | 执行成功（生命周期 Hook 均采用静默降级设计，异常时不阻塞宿主正常对话） |
| `1` | 状态或查找错误（如指定交接包不存在、已被其他活跃会话占用、分支发生漂移或跨工作区被拦截） |
| `2` | 命令行参数错误或输入的 JSON 未通过结构与证据字段校验 |
| `3` | `HANDOFF_SANDBOX_WRITE_BLOCKED`（沙盒拦截写入插件数据目录，需授权提权或配置 `writable_roots`） |

#### 可选环境变量

| 环境变量 | 说明 |
| :--- | :--- |
| `CODEX_HANDOFF_HOME` | 自定义插件数据存储根目录（优先级高于默认 `$PLUGIN_DATA`） |
| `CODEX_HOME` | 自定义 Codex 主目录路径（默认为 `~/.codex`） |
| `CODEX_HANDOFF_WARN_NET_BYTES` | 无 Token 用量事件时的会话日志净增长字节预警阈值（默认 `350000`） |
| `CODEX_HANDOFF_CRITICAL_NET_BYTES` | 无 Token 用量事件时的会话日志净增长字节临界阈值（默认 `450000`） |

---

### 许可证

本项目基于 [MIT License](./LICENSE) 发布。

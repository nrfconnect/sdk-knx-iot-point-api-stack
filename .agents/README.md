# Assistant files

This folder is the tool-neutral source for AI coding assistants working in
this repository. Each tool gets small generated pointer files in its own
folder; the content exists only once, here and in `AGENTS.md`.

## Layout

| Path | Role | Edit by hand |
|---|---|---|
| `AGENTS.md` | Project map, commands, rules, skill and agent routing | yes |
| `.agents/skills/<name>/SKILL.md` | A skill, with its supporting files next to it | yes |
| `.agents/agents/<name>.md` | An agent: name, description, capabilities, prompt | yes |
| `.agents/targets.toml` | One block per tool: its folders and tool names | yes |
| `CLAUDE.md` | Imports `AGENTS.md` for Claude Code | no, generated |
| `.claude/skills/<name>/SKILL.md` | Pointer to the skill | no, generated |
| `.claude/agents/<name>.md` | Pointer to the agent, Claude Code tool names | no, generated |
| `.github/agents/<name>.agent.md` | Pointer to the agent, Copilot tool names | no, generated |

A generated file holds the name, the description, for agents the tool list,
and one sentence that sends the assistant to the source file. It holds no
copy of the content. Generated files are committed, so every tool finds them
after a clone.

## Workflow

`scripts/sync_agent_files.py` reads the source and writes the generated files.
Nothing runs it automatically: run it by hand and commit the result.

```
python scripts/sync_agent_files.py           # write the generated files
python scripts/sync_agent_files.py --check   # write nothing, exit 1 if out of date
```

It needs Python 3.11 or newer and no extra packages.

| Change | Run the script |
|---|---|
| Text of a skill or agent, or a skill's supporting files | no |
| `name` or `description` in the front matter of a skill or agent | yes |
| `capabilities` of an agent | yes |
| Skill or agent added, removed or renamed | yes |
| `.agents/targets.toml` | yes |
| `AGENTS.md` | no |

The CI job `agent-files-lint` runs the script with `--check` on every push. It
fails when a generated file is missing, stale or edited by hand, and prints
the command to run.

## Add a skill

1. Create `.agents/skills/<name>/SKILL.md` with `name` (same as the folder)
   and `description` in the front matter.
2. Add a row to the Skills table in `AGENTS.md`.
3. Run the script and commit the source and the generated files.

## Add an agent

1. Create `.agents/agents/<name>.md` with `name` (same as the file name),
   `description` and `capabilities` in the front matter. Capabilities are
   tool-neutral: `read`, `search`, `edit`, `execute`.
2. Add a row to the Agents table in `AGENTS.md`.
3. Run the script and commit the source and the generated files.

## Add a tool

Add a `[targets.<tool>]` block to `targets.toml` with the folders the tool
reads and its names for the four capabilities, then run the script. A tool
that reads `AGENTS.md` and `.agents/skills/` itself needs no block.

Folder names and formats change between tool versions. Check the tool's
current documentation before adding or changing a block.

## Tool support

As documented by the vendors in November 2026:

| | Claude Code | GitHub Copilot |
|---|---|---|
| Instructions | `CLAUDE.md`, which imports `AGENTS.md` | `AGENTS.md` |
| Skills | `.claude/skills/` only | `.github/skills/`, `.claude/skills/`, `.agents/skills/` |
| Agents | `.claude/agents/*.md` | `.github/agents/*.agent.md` |

Known duplicates on the Copilot side, since it also reads the Claude folders:

- Each skill is found in `.agents/skills/` and as a pointer in
  `.claude/skills/`. Both lead to the same content.
- VS Code also reads `.claude/agents/`, so each agent is found twice there.
- Copilot also reads `CLAUDE.md`, which only imports `AGENTS.md`.

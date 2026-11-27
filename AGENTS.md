# KNX IoT Point API Stack

C implementation of the KNX IoT Point API (CoAP, OSCORE, SPAKE2+, mDNS) for
Linux, Windows, Zephyr and ESP-IDF. README.md has the user view.

## Assistant files

This file, `.agents/skills/` and `.agents/agents/` are the tool-neutral source
for every AI assistant. Tool-specific files (`CLAUDE.md`, `.claude/`,
`.github/agents/`, ...) are generated from them by
`python scripts/sync_agent_files.py`; the adapters per tool are in
`.agents/targets.toml`. Edit the source, never the generated files, and run the
script; CI (`agent-files-lint`) fails when they are out of date. When the
script is needed and how to add a skill, an agent or a tool:
`.agents/README.md`.

## Layout

- `src/` the stack: `resources/knx/` (KNX API), `resources/ri/` (Resource Interface),
  `core/` (runtime coordination), `messaging/coap/`, `security/`, `port/` and
  `util/`; `include/` holds public headers and is the application's only stack
  include root (plus the platform's `src/port/<platform>/`);
  the CTest `PublicHeaders.*` enforces it
- `src/messaging/`, `src/security/` and `src/port/` reach the KNX layer only
  through their own `*_knx_hooks.h`, implemented in
  `src/resources/knx/oc_knx_hooks.c`; the CTest `LayeringCheck.*`
  (`cmake/check_layering.cmake`) enforces it
- `tests/` test tiers, see `tests/README.md`:
  - `tests/unit/` Google Test unit tests (CTest)
  - `tests/fuzz/` libFuzzer harnesses (clang)
  - `tests/runtime/` pytest tests of the full stack against
    `tests/common/runtime_test_server.c` (the device)
  - `tests/conformance/` this stack's overrides for the conformance tier
  - `tests/iot-test-tool/` submodule: the conformance test tool (its own
    repository; plays KNX's template against the device)
  - `tests/common/` fixtures, the test server, the Docker runners
- `tests/FINDINGS.md` defects found by tests; `tests/TEST_CATALOG.md` the
  unit-test catalog

## Commands

- Unit: `cmake --preset=linux-test-gcc && cmake --build --preset=linux-test-gcc
  && ctest --preset=linux-test-gcc` (`windows-test-gcc` on Windows); also
  `linux-test-asan` and `linux-test-asan-clang` (both gate CI, a UBSan report
  fails the test); coverage `linux-coverage-gcc` /
  `windows-coverage-gcc`.
- Fuzz: `linux-fuzz-clang`.
- Complexity and format of a change:
  `python tests/common/tools/lizard_report.py --diff [BASE]`,
  `git clang-format --diff <merge-base>` (CI gate `quality-code`).
- Header include cycles: preset `linux-include-cycle` (CI gate). Stack object
  sizes on Cortex-M33: preset `arm-size`, Docker command in `docs/docker.md`.
- Runtime and conformance tiers: only in Docker,
  `tests/common/tools/run-in-docker.ps1 -Tier runtime|conformance
  [-Section 5.6] [-IncludeUncommitted]` (or `.sh`).
- Assistant files: `python scripts/sync_agent_files.py` (`--check` in CI).

## Rules

- Diagnose failures from evidence before proposing a fix.
- Do not change stack C code without the user's explicit approval. Tests and
  docs are allowed within the requested scope.
- For a stack C fix, include a regression test that fails without the fix.
- Changed C code leaves the touched functions no worse (`FAIL`) and better
  where cheap (`WARN`); see the test-driven-development skill.
- Changes to the conformance test tool belong in its repository, not in this
  stack's submodule. Check the device's C before stating how it behaves.
- Do not edit `CHANGELOG.md`; it is updated at release time.
- Do not commit or push unless asked.
- Public repository: no references to EITT's source code (no EITT C++ file
  or class names, no line numbers) and none to the conformance test tool's
  source names or line numbers; describe the behavior, and use
  `[parity:P-NNNN]` tags where the tool's register applies.

## Project memory

`tests/docs/memory/MEMORY.md` indexes standing feedback for this repository;
read it before starting a task.

## Skills

Load the matching skill and follow its complete workflow; do not load unrelated
skills.

| Work | Skill |
|---|---|
| Stack C change or refactor | `.agents/skills/test-driven-development/SKILL.md` |
| Review a stack change | `.agents/skills/code-review/SKILL.md` |
| Write a Google Test unit test | `.agents/skills/unit-test-writer/SKILL.md` |
| Write a runtime test | `.agents/skills/runtime-test-writer/SKILL.md` |
| Update or estimate the memory report | `.agents/skills/memory-footprint/SKILL.md` |
| Architecture review with measurements | `.agents/skills/architecture-review/SKILL.md` |

## Test tiers

Unit, runtime, and conformance are separate tiers; runtime does not include the
iot-test-tool conformance tests. For behavior covered by KNX's conformance
template, run the conformance tier in Docker; see `tests/README.md`. The
code-review skill defines when each tier is needed.

## Agents

Use only when the task matches; avoid extra agents for simple changes. A tool
without sub-agents reads the file and follows it itself.

| Task | Agent |
|---|---|
| Root cause of a failure, before suggesting a fix | `.agents/agents/debug.md` |
| Security review on request, or a change to network parsing, OSCORE, SPAKE2+ or access control | `.agents/agents/security-auditor.md` |
| Adversarial review of a stack C diff over 100 changed lines | `.agents/agents/quality-litigator.md` |

For code changes, the test-driven-development and code-review skills define the
gates and when additional review is needed. Use the smallest relevant test
command from Commands; state any skipped gate in the hand-off.

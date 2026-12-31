# AGENTS.md

Rules for AI coding agents working in this repository. Read `@README.md` first. It is the full specification: architecture, setup guide, phased roadmap, and the "done when" condition for every phase.

## What this project is

**Quarantix** is a web-based APK malware analysis platform: FastAPI backend, MobSF as the analysis engine, an isolated Android sandbox, a local AI interpretation layer, and a dashboard. It is **not** an Android app.

## Environment

- **Primary host: Kali Linux**, installed directly on the hardware (not in a VM or WSL2). The sandbox is built and tested only there. Windows is used only for non-sandbox work (editor, backend, dashboard, ML).
- Setup steps are in the README's **Complete Setup Guide**. Follow them instead of inventing your own.
- Use the project's Python virtual environment (`.venv`). Do not install Python packages system-wide.
- Docker Compose may be `docker compose` or `docker-compose` depending on the machine. Check which one exists before using it.
- Target machine: 16 GB RAM, 4 GB VRAM GPU (optional), 1 TB SSD.

## Hard safety rules (never break these)

1. **Never execute, install, or open an APK on the host machine or in the backend process.** APKs run only inside the isolated sandbox, and only in the Phase 3 sandbox code.
2. **Never add real malware to the repository**, including test fixtures. Use benign APKs only.
3. **Never run a real malware sample in dynamic analysis until the Phase 3 isolation design is approved and its egress test passes.** Until then, use benign APKs only.
4. **Never create a network path from the sandbox to the host, the LAN, or the internet.** Any change to sandbox networking needs an egress test that proves isolation.
5. **Never modify an uploaded file.** Store the original unchanged and work on copies.
6. **Never commit secrets.** Use environment variables, keep `.env` out of git, and update `.env.example` when you add a variable.
7. **Do not write malware, exploits, or evasion code.** This project analyzes suspicious files only.
8. **Do not change host system settings yourself** (firewall rules, `iptables`, network interfaces, drivers, BIOS, `sudo` installs). Write the exact commands and ask the user to run them.

## Architecture rules

- **Deterministic capture, AI interpretation.** Decompilation, execution, and traffic capture produce facts. AI only interprets them. Never let a model generate or alter a captured fact.
- **Grounded generation.** Every sentence in a model-written report must cite a finding ID. Add or keep a validator that rejects ungrounded sentences.
- **Raw results are append-only.** Store tool output unchanged, and write an audit-log row for every action on a sample.
- **MobSF is a separate service** called over its REST API (`/api/v1/upload`, `/api/v1/scan`, `/api/v1/report_json`) with the key in the `Authorization` header. Keep all MobSF calls in one client module, test it against a mock, and never copy or vendor MobSF code into this repo.
- **MobSF dynamic analysis limits:** it supports only a rooted Android emulator up to Android 11 (API 30), using a "Google APIs" image **without** the Play Store. Do not switch the sandbox to a newer image. The emulator connection comes from `MOBSF_ANALYZER_IDENTIFIER`, never from a hard-coded value.
- **Local-first AI.** Never call an external or paid AI API. Language-model calls go through one `LLMClient` interface to a local Ollama endpoint (`LLM_BASE_URL`, `LLM_MODEL`). A template fallback (`REPORT_MODE=template`) must always work.
- **No simulation mode.** Never fake or hard-code analysis results in product code. Mocks and fake data are allowed only in unit tests.
- **Respect the hardware budget.** Run one sandbox analysis at a time, and run the language model only after the sandbox run has finished.
- **Datasets** live in `data/` (git-ignored). Prefer pre-extracted feature files over raw malware APKs, so real samples are never handled on the host.

## Build process

- Work on **one roadmap phase at a time**, in order, as listed in the README. Do not start a later phase early.
- Write tests first, then the implementation. Run the tests before reporting a phase done.
- A phase is done only when its "done when" condition in the README passes.
- Phase 3 is safety-critical: **plan first, show the network design, and wait for approval before writing code.**
- Keep diffs small. Stop at the end of each phase and summarize what changed.
- If a requirement is unclear or conflicts with the rules above, ask instead of guessing.

## Code conventions

- Python 3.11+, type hints on all public functions, FastAPI with Pydantic models.
- Format and lint with `ruff`. Test with `pytest`.
- Config comes from environment variables through one settings module. No hard-coded URLs, keys, or paths.
- Log with the standard `logging` module. Never log secrets or full file contents.
- Frontend: keep API calls in one client module. No business logic in components.

## Do not

- Do not remove or weaken the audit log, hashing, or isolation checks to make a test pass.
- Do not invent results, metrics, or dataset numbers. Report what the code actually produced.
- Do not claim a phase is complete without running its tests.

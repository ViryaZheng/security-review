# `/security-review`

Lightweight, single-file pre-launch security review Skill for coding agents (Claude Code, OpenAI Codex, Cursor, OpenCode, and compatible Agent Skills runtimes).

**1 command · 1 Markdown file (110 lines) · zero dependencies**: performs a read-only audit of your pending diff or a specified path, reports only high-confidence High/Critical vulnerabilities backed by `file:line` source/sink/gap evidence, and applies minimal patches only after your confirmation.

---

## Install

**Option 1: Agent Skills CLI**

```bash
npx skills add ViryaZheng/security-review
```

**Option 2: One-line installer** (writes to `~/.claude/skills` and `~/.agents/skills`)

```bash
curl -fsSL https://raw.githubusercontent.com/ViryaZheng/security-review/main/install.sh | bash
```

**Option 3: Plugin Marketplace**

```text
/plugin marketplace add ViryaZheng/security-review
```

---

## Usage

Inside any repository session:

```text
/security-review                 # Audit current branch diff (or working tree)
/security-review src/auth/       # Audit a specific directory, file, or area
```

- In **OpenAI Codex**, invoke via `$security-review` (or pick `security-review` from `/skills`).
- When findings are reported, reply **“修”** (or **“修 1 3”**) to apply minimal patches and receive a standalone verification command.

---

## Scope & Guardrails

- **In scope**: Auth/IDOR, injection/RCE/SSRF/path traversal/XSS, hardcoded secrets & sensitive data leaks, dangerous configs, and Agent Skill/MCP contract violations.
- **Read-only audit**: No file edits, no running repo scripts, no subagent spawning, and explicit prompt-injection & `.env`/key-file guardrails.
- **Out of scope**: Dependency CVE scanning (SCA), full-repo historical audits, and runtime/infrastructure penetration testing.

## License

MIT

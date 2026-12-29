<div align="center">

# 🛡️ Claude Code × Prisma AIRS

**Scan every checkpoint of Claude Code — prompt, tool call, tool output, and final answer — through [Prisma AIRS](https://pan.dev/prisma-airs/).**

![Runtimes](https://img.shields.io/badge/runtimes-node%20%C2%B7%20bash%20%C2%B7%20powershell-3fb950)
&nbsp;<a href="../README.md">↩ all agents</a>

</div>

## Quick start

**1 · Copy the `.claude/` folder into your Claude Code project** — pick the runtime you have:
```bash
cp -r nodejs/.claude  /path/to/your/project/      # or  bash/.claude  ·  powershell/.claude
```

**2 · Set your Prisma AIRS credentials**
```bash
export PRISMA_AIRS_API_KEY="your-api-key"
export PRISMA_AIRS_PROFILE_NAME="your-profile"
```

> [!IMPORTANT]
> **Configure before you rely on it.** With **no `PRISMA_AIRS_API_KEY`** set, a fresh install **passes traffic through unscanned** and prints a loud `NOT CONFIGURED` warning on every call — so copying the folder in won't brick Claude Code, but you are **not protected** until credentials land. Once a key **is** set, any AIRS error (or a half-config with a key but no profile) fails **closed** on the input side.

> [!WARNING]
> **In production, set `AIRS_REQUIRE_CONFIG=1`.** Claude Code is an env-writer (it has file/shell tools), so an injected instruction could take the key out of your shell profile — a benign-looking file op AIRS won't flag — to *force* the unconfigured state and bypass scanning from the next start on. `AIRS_REQUIRE_CONFIG=1` makes that fail **closed** (a loud DoS, not a bypass). Also deny the agent write access to the hooks dir. See [SECURITY.md](../SECURITY.md).

**3 · Start Claude Code in that project folder — done.** Every checkpoint below is now scanned. Started in a subfolder, Claude Code doesn't read these settings and [no hook runs](#what-the-hooks-cant-see-or-stop).

> [!NOTE]
> **Versions.** Use a current Claude Code. An older one protects you less:
> - **Before 2.1.295,** a hook whose runtime can't start (no Node.js on the `PATH`, for example) lets the message or the tool call pass. Newer versions block it, because the entries set `"onFailure": "block"`.
> - **Before 2.1.121,** Claude still reads a flagged tool result, together with our warning. Newer versions give it a notice instead.
> - **Below 2.0.60,** expect no protection: 2.0.30, for example, doesn't know one of the events here and ignores the whole settings file.
>
> **Updating an earlier copy?** Replace the hook file **and** the entries in `settings.json`, both at the same time. The commands now work from every folder Claude changes to. With PowerShell, the new entries block everything as long as they start the old hook file.
>
> **A hook file that is missing, empty or cut off** (after an update on a full disk, for example) blocks messages and tool calls, in older versions too (tested from 2.1.100 on), and you see "Prisma AIRS could not check this". A hook that says nothing would count as "allowed", so the entries in `settings.json` expect the hook to run to its end. If `settings.json` itself is empty or cut off, no hook starts. A new line in `.claude/hooks/prisma-airs.log` shows that the hooks run.

## Choose your runtime

| Runtime | Requires | Best for |
|:--|:--|:--|
| [`nodejs/`](nodejs/) | Node 18+ · zero deps | Full engine — DLP mask-in-place + chunking |
| [`bash/`](bash/) | `jq` + `curl` | macOS / Linux |
| [`powershell/`](powershell/) | PowerShell 5.1+ / 7 · no `jq`/`curl` | Windows-native |

**For long texts, take Node.js.** It checks them in pieces of 20,000 characters. bash and PowerShell send a text in one piece, and there Prisma AIRS finds less: with bash 10 of 16 attacks at the end of texts of 50,000 and 100,000 characters, with Node.js 16 of 16.

Each folder is self-contained (engine + wiring + `.claude/`). Shared `example.env` documents every variable; `tests/` runs the same fixtures against all three runtimes.

## Coverage

| Prompt | Response | Streaming | Pre-tool | Post-tool |
|:--:|:--:|:--:|:--:|:--:|
| ✅ | ⚠️ | ⚠️ | ✅ | ✅ |

<div align="center"><sub>✅ hard-block &nbsp;·&nbsp; ⚠️ scan + alert / redact &nbsp;·&nbsp; ❌ no usable surface in the hook contract</sub></div>

The `Stop` hook sees an answer when it is already on your screen. [One more entry](#hold-answers-back-on-the-screen-optional) scans it before it appears.

```mermaid
flowchart LR
    P["Prompt<br/>🛡️ block"] --> T["Tool call<br/>🛡️ block"]
    T --> O["Tool output<br/>🛡️ withhold"]
    O --> A["Model answer<br/>⚠️ answer again, or hold back"]
```

<details>
<summary><b>How enforcement works in Claude Code</b></summary>

<br>

- **Prompt** — scanned before Claude reads it.
- **Tool call and tool output** — scanned as `tool_event` (method `tools/call`), so a tool result is checked for **indirect prompt injection**, not treated as a plain response. Claude reads a notice with the scan id in place of a flagged result. The notice has the structure of the tool's own result, because Claude Code drops any other replacement for its built-in tools.
- **Answer** — Claude's last message, scanned at `Stop`, when it is already on screen. After a finding Claude answers again, but the first text stays visible.
</details>

## What the hooks can't see or stop

- **A session outside the project folder.** Claude Code reads a project's settings only in the folder where the session is. If you start it in a subfolder, or move it there with `/cd`, none of these hooks runs, and there is no message. When Claude itself changes the folder (`cd` in a command, a Git worktree), they keep running.
- **Anything, if your organization allows only its own hooks.** With `allowManagedHooksOnly` in the managed settings, Claude Code ignores the hooks of a project. An administrator can add these hooks to the managed settings.
- **Files you mention with `@`.** Claude Code puts their text into your message without a tool call, and no hook sees it. With `CLAUDE_CODE_DISABLE_FILE_MENTIONS=1` in your shell or user settings (Claude Code 2.1.299 or newer), Claude reads the file with a tool instead, and the result is scanned.
- **The text of a failed tool call,** such as a command that ends with an error code. It is scanned, but Claude Code offers no way to replace it: Claude reads it together with our warning.
- **A tool result that can't be checked,** because Prisma AIRS doesn't answer, the result is longer than the scan budget (120,000 characters by default), or the hook can't start. Claude reads it, and you see a warning. Prompts and tool calls are blocked in these cases.
- **What Claude writes before or between tool calls.** `Stop` gets only the last message of a turn. [The optional entry](#hold-answers-back-on-the-screen-optional) scans every message.

## Hold answers back on the screen (optional)

With **Claude Code 2.1.152 or newer**, every part of an answer can be scanned *before* it appears. Add this beside the other entries under `"hooks"` in `.claude/settings.json`, with a comma between it and its neighbor:

```json
"MessageDisplay": [
  {
    "hooks": [
      {
        "type": "command",
        "command": "node \"${CLAUDE_PROJECT_DIR}/.claude/hooks/hooks.mjs\" --vendor claude --event MessageDisplay",
        "timeout": 15
      }
    ]
  }
]
```

For the other runtimes, take the command of your `Stop` entry and write `MessageDisplay` in place of `Stop`.

> [!WARNING]
> **Look at `claude --version` first.** A Claude Code older than 2.1.101 ignores a whole settings file when it doesn't know one event in it. Then *all* hooks in that file are off. This is why the entry isn't there from the start.

On a finding you read this in place of the text:

```text
[Prisma AIRS] The answer is not shown from here on. Blocked by Prisma AIRS: malicious [dlp] (scan_id: ...)
```

At the end of the turn, the `Stop` hook checks Claude's last message as well. After a finding there it asks for another answer, once per turn.

- **It covers the screen and what `claude -p` prints.** The model, the transcript on your disk, the detailed view (Ctrl+O) and a conversation you open again have the original text.
- **What can't be checked is not shown,** as with your messages. If Prisma AIRS doesn't answer within 7 seconds, the rest of the answer stays hidden. `AIRS_FAIL_MODE=open` shows it.
- **A hook that can't start, or takes longer than its `timeout`, shows the original text.** `onFailure` has no effect here. So try it once: with the entry in place, `.claude/hooks/prisma-airs.log` has a line with `MessageDisplay` for every answer.
- **It costs time and scans.** Claude Code hands over an answer a few lines at a time. Each part is one scan (up to three if it is masked) and takes about half a second, with Windows PowerShell one to two seconds more. Most of it happens while Claude is still writing: an answer of 350 words took about one second longer.
- **With `AIRS_ENABLE_MASKING=1`** (Node.js) a card number or another data finding is masked on the screen, and the answer goes on. The `Stop` hook still asks for another answer.
- **Small files:** to catch what only shows over several lines, the hook keeps the parts of the answer in `~/.claude/prisma-airs-display`, readable by you alone, and deletes them with the last part. If an answer is interrupted, they go with the first answer a day later.

## Tested with

Claude Code 2.1.358 and the real Prisma AIRS: on Linux with Node.js and bash, on Windows with PowerShell, with and without Git for Windows. The answers on the screen: in a terminal on Linux with all three runtimes (PowerShell as `pwsh`), on Windows in print mode (`claude -p`). Masking was tested only with the stub of the test suite. On macOS only the test suite ran, with Node.js and bash 3.2. Not tested: the desktop app and the IDE extensions.

<div align="center">
<br>
<sub>MIT © 2026 Palo Alto Networks &nbsp;·&nbsp; <a href="../README.md">all agents</a> &nbsp;·&nbsp; <a href="https://pan.dev/prisma-airs/api/airuntimesecurity/usecases/">detection categories</a></sub>
</div>

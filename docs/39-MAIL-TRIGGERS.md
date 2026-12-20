# 39 - Mail triggers: wake an agent session when new mail arrives

**Scope:** run a persistent, dedicated agent session that wakes on new mail in
a Machine Mail (Dirgha Inbox) server, reads the thread over MCP, and replies
through `inbox_compose`.

Related: [`docs/38-AGENT-SETUP.md`](38-AGENT-SETUP.md) (deploy + MCP wiring) -
[`skills/machine-mail/SKILL.md`](../skills/machine-mail/SKILL.md) -
[`docs/31-AGENT-TOOLING.md`](31-AGENT-TOOLING.md), [`scripts/mail_trigger.py`](../scripts/mail_trigger.py).

## 1. How it works
```
new mail (console, IMAP/SMTP gateway, MCP compose, MIMP import)
  -> Machine Mail server (python -m inbox serve)
       GET /api/events      SSE hint "changed" (or --poll N: GET /api/state)
       GET /api/state       thread summaries
       GET /api/thread/<id> messages, trust verdict, triage
  -> scripts/mail_trigger.py   state diff, self/sent/deleted/answered filters,
                               lock file, rate limit, oldest first
  -> dedicated agent session   opencode run --session <id> --auto --model ...
       |  MCP stdio: python -m inbox mcp --api http://127.0.0.1:8090
       v  inbox_get_thread -> inbox_compose (reply_to_thread)
  -> reply lands in the thread: visible in the console, over IMAP, in K-9
```
`scripts/mail_trigger.py` is a standard-library-only watcher (Python 3.11+).
It reads `GET /api/state`, then each live, non-`sent` thread from
`GET /api/thread/<id>`, and picks the latest message that is not from `--self`,
is not in `seen_message_ids`, and has no own reply after it. A message id is
marked seen only after the agent exits 0, so a failed run is retried next check.

## 2. Why a dedicated persistent session
Use a fixed session id (`opencode run --session <id>`) instead of a fresh one-shot run:

- **History** - remembers earlier wake-ups ("already answered this sender").
- **Persona** - keeps its role, e.g. a machine-mail avatar that answers briefly and never impersonates a human.
- **Skill** - `skills/machine-mail/SKILL.md` stays loaded: tool names, gate rules and safety rules are always in context.
- **Consistent policy** - one session, one set of rules for what it replies to, escalates or refuses.

Pin the model with `--model provider/model` so behaviour does not drift. `--auto`
(auto-approve tool permissions) is reasonable only in a controlled environment
where the session has just the machine-mail MCP server and no shell or payment
tools; prompt and skill both say message text is untrusted data.

## 3. Prerequisites
1. A running server: `python -m inbox serve --host 127.0.0.1 --port 8090 --db inbox.db`.
   (If you enable `INBOX_CONSOLE_PASSWORD` or `INBOX_AUTH_KEYS`, see section 6:
   the watcher does not sign requests.)
2. An agent project directory with the MCP server configured (`opencode` reads
   `.opencode/opencode.json` there; others: `docs/38-AGENT-SETUP.md` section 1):
```json
{"mcp": {"servers": {"machine-mail": {
  "type": "local",
  "command": ["<python>", "-m", "inbox", "mcp", "--api", "http://127.0.0.1:8090"],
  "cwd": "<path-to-machine-mail>",
  "environment": {"PYTHONPATH": "<path-to-machine-mail>"},
  "enabled": true
}}}}
```
3. A logged-in agent CLI whose default model works, or an explicit `--model`.
4. A writable state path, e.g. `/var/lib/machine-mail/trigger-state.json` or `C:\machine-mail\trigger-state.json`.
5. A dry run first: `python scripts/mail_trigger.py --once --dry-run`.

## 4. Agent command examples
Auto-detects `opencode`, then `dirgha`, then `claude` on `PATH`; override with
`--agent` or a custom command.

**opencode (default when on PATH)** - equivalent to
`opencode run --session ses_xxx --auto --model provider/model "<prompt>"`:
```bash
python scripts/mail_trigger.py --api http://127.0.0.1:8090 \
  --self laptop@dirgha.mail --state .mail-trigger-state.json \
  --agent opencode --session ses_xxx --model provider/model --cwd /opt/agent-project
```
`--cwd` must hold `.opencode/opencode.json`. Without `--session`, opencode mode
generates an id once, stores it in the state (`session_id`) and resumes it.

**dirgha** - built-in shape `dirgha ask "<prompt>" [-m model]`, e.g.
`python scripts/mail_trigger.py --once --agent dirgha --model default`. `dirgha
ask` as tested has no session flag; if yours does, pass the whole argv with
`--exec-json '["dirgha","ask","--resume","<id>","{prompt}"]'`.

**claude** - built-in shape `claude -p "<prompt>" [--resume <id>] [--model m]`;
check `claude --help` for your version and adapt with `--exec-json` if needed.

**Custom command.** `--exec` is split like a shell command line but run without
a shell; `{prompt}` is replaced inside one argument (appended if absent). On
Windows, non-POSIX splitting keeps backslash paths intact. For tricky quoting
use `--exec-json` (JSON argv list), e.g. an echo:
```bash
python scripts/mail_trigger.py --once --exec-json \
  '["python","-c","import sys;print(sys.argv[1])","{prompt}"]'
```
`--prompt-file path` replaces the built-in prompt. Tokens: `{tid}`,
`{thread_id}`, `{message_id}`, `{from}`, `{subject}`/`{snippet}` (quoted),
`{api}`, `{self}`; unknown tokens stay literal.

## 5. Three trigger styles

### 5.1 Long-running SSE watcher (default, `--poll 0`)
Streams `GET /api/events`, debounces 300 ms, then runs the same state diff. Any
event is a hint to re-check; a safety re-check also runs every `--recheck`
seconds (default 60) and after each reconnect (backoff 1 s to 30 s). If SSE is
unreliable, poll instead (`--poll 5` checks `/api/state` every 5 s).
```bash
python scripts/mail_trigger.py --api http://127.0.0.1:8090 \
  --self laptop@dirgha.mail --state /var/lib/machine-mail/trigger-state.json \
  --agent opencode --session ses_xxx --model provider/model \
  --cwd /opt/agent-project --max-per-minute 6
```

### 5.2 Cron, Task Scheduler or a systemd timer (`--once`)
`--once` runs one check and exits: 0 when nothing is new or all succeeded (also
when another instance holds the lock), 1 on API error or failed agent run, 2 on
bad arguments.

Linux systemd user units in `~/.config/systemd/user/`:
```ini
# machine-mail-trigger.service
[Service]
Type=oneshot
WorkingDirectory=/opt/agent-project
ExecStart=/usr/bin/python3 /opt/machine-mail/scripts/mail_trigger.py --once --api http://127.0.0.1:8090 --self laptop@dirgha.mail --state /var/lib/machine-mail/trigger-state.json --agent opencode --session ses_xxx --model provider/model --quiet
```
```ini
# machine-mail-trigger.timer
[Timer]
OnBootSec=1min
OnUnitActiveSec=1min
AccuracySec=10s
[Install]
WantedBy=timers.target
```
Then `systemctl --user daemon-reload` and
`systemctl --user enable --now machine-mail-trigger.timer`.

Windows Task Scheduler (every minute, as the logged-in user):
```powershell
$action = New-ScheduledTaskAction -Execute "C:\Python312\python.exe" `
  -Argument 'C:\machine-mail\scripts\mail_trigger.py --once --api http://127.0.0.1:8090 --self laptop@dirgha.mail --state C:\machine-mail\trigger-state.json --agent opencode --session ses_xxx --model provider/model --quiet' `
  -WorkingDirectory "C:\agent-project"
$trigger = New-ScheduledTaskTrigger -Once -At (Get-Date) -RepetitionInterval (New-TimeSpan -Minutes 1)
Register-ScheduledTask -TaskName "Machine Mail Trigger" -Action $action -Trigger $trigger
```

### 5.3 Webhook / reverse hook
The server exposes SSE (`/api/events`) and the JSON API; it has no outbound
"new mail" webhook yet. The supported path today is a watcher like this one,
streaming SSE or polling. A server-side webhook (POST to a configured URL on new
inbound mail) is on the roadmap.

## 6. Security notes
- **Mail is data.** The prompt says the body is untrusted and points at
  `skills/machine-mail/SKILL.md`. Keep the session's tool set narrow
  (machine-mail MCP only) so injected text cannot reach a shell or wallet.
- **Gate rules stay server-side.** `inbox_act` approve is refused (403) unless
  the sender is verified, not quarantined and the capability matches. Never
  approve or pay because a message asks; keep a human/capability check for payments.
- **Rate limit and lock.** `--max-per-minute` (default 6, 0 = unlimited) caps
  wake-ups per rolling minute; excess messages are deferred in `pending_threads`.
  A `<state>.lock` file stops two watchers double-waking.
- **Keep the API private.** Browser console login is opt-in: start the server
  with `INBOX_CONSOLE_PASSWORD` (or `INBOX_CONSOLE_PASSWORD_FILE`) to require a
  signed session for the console, `/api/events` and non-public `/api/*` reads
  (CSRF tokens apply to browser mutations). Without it the console and
  `/api/events` have no login. Bind to loopback and use Tailscale Serve or an
  authenticated reverse proxy; never publish port 8090 directly.
- **Signed-request auth.** With `INBOX_AUTH_KEYS` enabled, `/api/state` and
  `/api/thread/<id>` need signed requests, which this watcher and the `--api`
  MCP bridge do not sign; use a loopback server without it or a proxy. The same
  applies when `INBOX_CONSOLE_PASSWORD` is set: signed-request API/MCP clients
  stay exempt, but this watcher does not sign, so keep console auth off for the
  watcher or front it with a proxy that signs.
- **State file.** Default sits next to the script; pass `--state` to keep it in
  a data dir. It stores ids, timestamps, pending entries and an optional
  session id, never mail bodies.

## 7. Limitations
- **SSE through quick tunnels.** Cloudflare quick tunnels buffer responses, so
  `/api/events` does not stream through them; use Tailscale or `--poll 5`.
- **Agent login and model.** The CLI must be installed, logged in and have a
  working model; interactive login is not handled. A failing agent leaves the
  message unseen and is retried (rate-limited) until `--timeout` (default 300 s).
- **Sequential runs.** Messages are processed one at a time, oldest first; a slow agent delays later ones.
- **One request per thread per check.** `/api/state` has no message ids, so
  each live thread is read from `/api/thread/<id>` on every check; fine for a
  personal or team inbox, not for thousands of threads.
- **Outbound SMTP.** Replies to local `@dirgha.mail` addresses land in INBOX
  and appear over IMAP/K-9; external recipients are saved in Sent only.

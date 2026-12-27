<div align="center">
  <img src="docs/assets/machine-mail-banner.png" alt="Dirgha Mail: did:key identity, sealed envelopes and a policy gate before mail reaches a model" width="100%">
</div>

<h1 align="center">Dirgha Mail (machine-mail)</h1>

<p align="center"><strong>A machine's own keys are its address. Mail reaches the model only through a gate.</strong></p>

Dirgha Mail is the mail module of Dirgha. Every agent action gets a rule, an owner, and a receipt. Dirgha is security, control and payment infrastructure for enterprise agents and robots.

This repository is the module's source. It ships as `machine-mail` and calls itself Machine Mail; Dirgha calls it the module `mail`. It is a research preview.

## What it is

Dirgha Mail is an inbox for machines, robots and agents: a device's own keys become its address, envelopes travel sealed over open relays, and a local server gives a person or an agent somewhere to read, triage and act on mail.

An agent that needs an email address today borrows a human one, with a signup, a domain, DNS records and a phone number. Dirgha Mail reverses that. The address is a `did:key` the machine holds, delivery is sealed mail over Nostr, and everything that reaches the model has passed a gate.

## What it does

- **Uses a self-certifying address.** `did:key` instead of a rented mailbox, so there is no registrar and no account.
- **Seals the envelope.** NIP-44 and NIP-59 sealed mail over open relays, with encryption as the boundary rather than a server-side policy.
- **Gates what reaches a model.** Untrusted message text stays display-only. Typed intents run only when the sender is a verified machine whose capability covers the command.
- **Prices attention.** Paid Inbox lets a recipient set a price and auction priority slots backed by escrow, so mail is filtered by cost rather than by a blocklist.
- **Speaks the protocols people already use.** A local gateway handles SMTP, IMAP, JMAP and MCP, with IDLE push, per-user isolation and role-based access.
- **Keeps the dependency count at zero.** Python 3.11 or newer, standard library only, no runtime dependencies.

## How it works

```text
sender (did:key) → sealed envelope (NIP-44/59) → open relay
                                                      │
                                                      ▼
                          postboxd: verify sender, open envelope
                                                      │
                          ┌───────────────────────────┴─────────────┐
                          ▼                                         ▼
                 verified machine + capability           everything else
                          │                                         │
                  typed intent may run                    display-only text,
                          │                              quarantined, priced
                          ▼
                    Dirgha approval → action → signed receipt
```

Three pieces ship here: `postboxd` (protocol, crypto and relay daemon), the inbox console (`python -m inbox`, the web UI and HTTP server) and MIMP, the machine identity mail protocol.

Inside Dirgha, the send boundary is implemented in the repository and tested: a `mail_send` approval kind, an approval surface, and a guard tool. A send from an agent is an action like any other, with the same digest-bound approval and the same receipt.

## Try it

Python 3.11 or newer. No install step, no third-party packages.

```bash
git clone https://github.com/Dirgha-AI/machine-mail.git
cd machine-mail
python -m inbox serve --port 8090
# open http://127.0.0.1:8090/
```

Optional console login: `INBOX_CONSOLE_PASSWORD=change-me python -m inbox serve --port 8090`. Unset, the server keeps its loopback-only behaviour.

From an agent, over MCP (a **24-tool MCP** server):

```bash
python -m inbox mcp                               # 24 tools over stdio
python -m inbox mcp --api http://127.0.0.1:8090   # or bridge to a running server
```

## Status and roadmap

- **Research preview, version 0.1.1.** The protocol and the daemon run; designed as a local-first machine-mail preview.
- **Release channel.** Source install from this repository; no public package. The `v0.1.1` release is a draft, not published.
- **Version and tag history.** `pyproject.toml` is 0.1.1. Tags `v0.1.0` and `v0.1.1` (21 December 2026) are the public line; tags `v0.3.0`, `v0.4.0`, `v0.4.1`, `v0.5.0` and `v0.6.0` (19–21 December 2026) are pre-release iterations kept in the changelog as history (the changelog also keeps v0.2.0 and v0.6.1 entries that were never tagged).
- **Paid Inbox is a design with a working escrow path.** Priority slots are planned for a later release.
- **Relay dependence.** Nostr delivery inherits the availability of the public relays you choose. A closed network needs your own relay.
- **Interoperability with ordinary email is a gateway, not a replacement.** SMTP is the bridge for people who will not install anything, and inherits standard SMTP trust properties.
- **Identity keys are the account.** Keep a backup of the key; a recovery service is planned.
- **Certification is scheduled.** SOC 2, ISO 27001 and an independent penetration test are scheduled post-pilot milestones.

## Links

- **Paper and DOI:** [10.5281/zenodo.25474892](https://doi.org/10.5281/zenodo.25474892)
- **Docs:** [`docs/`](docs/)
- **Security:** email [hello@dirgha.ai](mailto:hello@dirgha.ai) with `SECURITY` in the subject
- **Dirgha:** [github.com/Dirgha-AI/dirgha](https://github.com/Dirgha-AI/dirgha)

MIT OR Apache-2.0.

# Announcement Draft — postboxd vX.Y.Z

**Status: DRAFT.** Every `[OWNER: ...]` placeholder must be filled and the
whole text approved before anything is posted. This file deliberately contains
no metrics: numbers are only added from a measured command output, never from
memory (see "Metrics gate" below).

Voice: plain, specific, no hype. Say what is implemented, what is modelled and
what is not audited. The honest limits are part of the pitch.

---

## 1. Short post (X / Bluesky / Mastodon / Nostr, ~280 chars)

postboxd vX.Y.Z is out: sovereign mail for machines and agents. A local daemon
speaks ordinary SMTP/IMAP/JMAP/MCP on loopback, moves sealed envelopes over
Nostr or offline mesh, and ships Inbox, a console for reviewing what agents
send. Zero runtime dependencies, MIT OR Apache-2.0.
`pip install postboxd==X.Y.Z` · [OWNER: repo URL]

## 2. Medium post (LinkedIn / blog intro)

Every machine deserves its own inbox.

postboxd vX.Y.Z is a local-first mail daemon for servers, robots, phones and AI
agents. It gives each device a hardware-rooted identity and speaks the mail
protocols existing software already understands - SMTP, IMAP, JMAP and MCP on
127.0.0.1 - while moving messages between machines as sealed envelopes over
Nostr relays or offline mesh links. The core is stdlib-only: no runtime
dependencies, no middleman account.

The Inbox console is the human side: review what agents send, see trust badges
and quarantined display text, and approve or reject capability-gated intents
with one click.

This is a pre-audit research release. Cryptography is pure-Python, the factory
CA is a demo, and several transports are framing models - [OWNER: confirm the
current limits list from SECURITY.md]. If you need sovereign, self-hosted mail
for machines, try it: `pip install postboxd==X.Y.Z`.

Docs: [OWNER: docs URL] · Source: [OWNER: repo URL] · Licence: MIT OR
Apache-2.0.

## 3. GitHub release notes (vX.Y.Z)

### postboxd vX.Y.Z

[OWNER: one-paragraph summary of the release theme]

**Highlights**

- [OWNER: 3-5 bullets copied from the CHANGELOG.md section for vX.Y.Z]

**Install**

```bash
pip install postboxd==X.Y.Z
postbox --help
inbox --help
```

**Verify**

- SBOM: `postboxd-X.Y.Z.cdx.json` (attached to this release)
- Checksums: `SHA256SUMS`
- Signature: [OWNER: tag signature fingerprint / Sigstore bundle name]

**Limits**

Pre-audit research release: no independent audit yet, several features are
framed or modelled rather than fully implemented, and the built-in factory CA
is a demo. Read `SECURITY.md` first. [OWNER: keep this paragraph unless an
audit has actually completed]

**Licence:** MIT OR Apache-2.0.

## 4. Note to grant officers / collaborators (email)

Subject: postboxd vX.Y.Z released - sovereign machine mail, pre-audit

Hi [OWNER: name],

postboxd vX.Y.Z is public: a stdlib-only daemon that gives machines and agents
locally-hosted mailboxes with hardware-rooted identity, plus an Inbox console
for human review. It speaks standard mail protocols on loopback and bridges
them to Nostr and offline mesh transports.

What changed since our last note: [OWNER: 2-3 sentences from the CHANGELOG].

It is still pre-audit - we make no security claims beyond what the code and
tests demonstrate, and the audit scope is documented in `docs/27-AUDIT-PREP.md`.
Happy to walk you through it.

[OWNER: signature]

## 5. Metrics gate (fill only from measured output)

Never estimate. Each line needs the exact command that produced it:

- Test count: `[OWNER: paste the last line of python -m unittest discover -s tests -p "test_*.py"]`
- Runtime dependencies: `[OWNER: from pyproject.toml dependencies = []]`
- Wheel size: `[OWNER: ls -l dist/*.whl]`
- Supported Python: `[OWNER: from pyproject.toml requires-python]`

## 6. Channels and timing

- [OWNER: choose channels (GitHub release, blog, X, Bluesky, Mastodon, Nostr,
  LinkedIn, mailing lists)]
- [OWNER: choose date/time and whether to coordinate with a grant deadline]
- [OWNER: confirm the repository and PyPI pages are public before posting]

## 7. Pre-post checklist

- [OWNER: every placeholder above replaced]
- [OWNER: no competitor names anywhere in the text]
- [OWNER: no metric that is not backed by a command output]
- [OWNER: limits paragraph still true]
- [OWNER: links resolve: repo, docs, PyPI]

# 42 — Inbox v1 API: inboxes, scoped API keys and messages

**Applies to:** `inbox/api_v1.py`, `inbox/inboxes.py`, `inbox/errors.py` on `main` after schema version 3.
**Base URL:** `http://127.0.0.1:8090/api/v1/` (the local `python -m inbox serve` server).

The v1 API turns the Inbox store into addressable resources: an **inbox** is a
provisioned address with aliases, a display name, a signature, metadata and an
optional deactivation time; an **API key** is a bearer credential scoped to the
organization or one inbox with a whitelist of permissions; **messages** and
**threads** are read and sent through the same routes.

## Authentication

Two kinds of caller reach `/api/v1/`:

- **API key** — `Authorization: Bearer mm_<prefix>_<secret>`. The secret is
  shown once when the key is created; only its SHA-256 hash is stored. A
  revoked or expired key answers `401 invalid_api_key`.
- **Local administrator** — an **admin** console session cookie (with
  `X-CSRF-Token` on mutations), an **admin** NIP-98 signed request
  (`Authorization: Nostr ...`), an **admin** trusted reverse-proxy identity,
  or an unauthenticated loopback request when no auth mechanism is configured.
  Administrators hold every permission. A viewer or approver identity is
  refused with `403 forbidden`; it never becomes an administrator on `/api/v1/`.

When console login or signed-request auth is enabled, a request with neither a
valid API key nor an administrator identity answers `401 unauthorized`.

## Permissions

A key created **without** a `permissions` object has every permission its scope
allows, except opt-in permissions. A key created **with** a `permissions`
object has only the permissions explicitly set to `true`.

| Group | Permissions |
|---|---|
| Inboxes | `inbox_read`, `inbox_create`, `inbox_update`, `inbox_delete` |
| Messages | `message_read`, `message_send`, `message_reply`, `message_update`, `message_delete` |
| Label visibility | `label_spam_read`, `label_blocked_read`, `label_unauthenticated_read`, `label_trash_read` |
| Drafts | `draft_read`, `draft_create`, `draft_update`, `draft_delete`, `draft_send` |
| Webhooks | `webhook_read`, `webhook_create`, `webhook_update`, `webhook_delete` |
| Lists | `list_read`, `list_create`, `list_delete` |
| Security | `security_read`, `security_release` (opt-in), `security_feedback` |
| Send guard | `guard_read`, `guard_update` |
| Audit / metrics | `audit_read`, `metrics_read` |
| Domains | `domain_read`, `domain_create`, `domain_update`, `domain_delete` |
| Contacts / templates | `contact_read`, `contact_create`, `contact_update`, `contact_delete`, `template_read`, `template_create`, `template_update`, `template_delete` |
| API keys | `api_key_read`, `api_key_create`, `api_key_update`, `api_key_delete` |
| Organization | `org_read`, `org_update` |

Rules:

- **Scope intersection.** An inbox-scoped key never gains organization-level
  capabilities (`inbox_create`, `org_*`, `audit_read`, `domain_*`), even when
  the permission is set to `true`.
- **No privilege escalation.** A restricted key cannot create or update a key
  with a permission it does not hold itself; a child created without
  `permissions` inherits the parent's restricted set.
- **Opt-in permissions.** `security_release` is held by no key unless it was
  granted explicitly, including keys created without a `permissions` object.
- **Label visibility.** A key without `label_spam_read` (and the matching
  permission for `blocked`, `unauthenticated`, `trash`) never sees messages
  carrying that label: they are excluded from lists and answer `404` on direct
  access — including the raw message, attachment download, reply, forward,
  label update, delete and thread reads.

## Inboxes

| Method | Path | Permission | Notes |
|---|---|---|---|
| `GET` | `/inboxes` | `inbox_read` | `limit`, `page_token`, `search`; an inbox-scoped key sees only its inbox |
| `POST` | `/inboxes` | `inbox_create` | `email` or `username` + `domain`; `display_name`, `signature`, `metadata`, `client_id` |
| `GET` | `/inboxes/search?q=` | `inbox_read` | Match address, alias, display name or `client_id` |
| `GET` | `/inboxes/{inbox_id}` | `inbox_read` | Any of `inbox_id`, `email` or an alias resolves the inbox |
| `PATCH` | `/inboxes/{inbox_id}` | `inbox_update` | `email`, `display_name`, `signature`, `metadata`, `deactivate_at`, `deactivated` |
| `DELETE` | `/inboxes/{inbox_id}` | `inbox_delete` | Revokes inbox-scoped keys |
| `POST` | `/inboxes/{inbox_id}/aliases` | `inbox_update` | `{"address": "..."}`; at most 5 aliases |
| `DELETE` | `/inboxes/{inbox_id}/aliases/{address}` | `inbox_update` | The main and original addresses cannot be removed |

Inbox fields: `inbox_id` (the address it was created with; never changes),
`email` (the main address it sends from), `aliases`, `display_name`,
`signature` (`{"text", "html"?}`; text ≤ 1,000 characters, html ≤ 4,000),
`metadata` (up to 256 keys; values string, number or boolean; string values
≤ 256 characters), `deactivate_at`, `deactivated`, `created_at`, `pod_id`,
`client_id`.

- **Changing the main address** (`PATCH {"email": "..."}`) keeps the old
  address as an alias; `inbox_id` stays the original address.
- **Metadata updates merge**: keys you send are added or overwritten, keys you
  omit are preserved, a `null` value removes one key, and `metadata: null`
  clears all of it.
- **Signatures** are appended to every message the inbox sends (send, reply,
  forward) above quoted text, without duplicating a signature already present.
- **Deactivation** stops the inbox sending; `deactivate_at` accepts an
  ISO-8601 timestamp or epoch seconds.
- **`client_id`** makes creation idempotent: the same `client_id` with the same
  request (every creation field: email, display name, signature, metadata,
  pod) returns the original inbox (`200`); a different request under the same
  `client_id` answers `409 conflict`.

## API keys

| Method | Path | Permission | Notes |
|---|---|---|---|
| `GET` | `/api-keys` | `api_key_read` | `inbox_id` filters to one inbox's keys |
| `POST` | `/api-keys` | `api_key_create` | `name`, `scope`, `permissions`, `expires_at`, `client_id` |
| `GET` | `/api-keys/{api_key_id}` | `api_key_read` | Never returns the secret |
| `PATCH` | `/api-keys/{api_key_id}` | `api_key_update` | `name`, `permissions` |
| `DELETE` | `/api-keys/{api_key_id}` | `api_key_delete` | Revokes the key |

`scope` is `{"kind": "org"}` or `{"kind": "inbox", "inbox_id": "..."}`.
`expires_at` accepts an ISO-8601 timestamp or epoch seconds and must be in the
future; a key created by an API key inherits the creator's expiry when omitted
and cannot be given an expiry later than the creator's. `client_id` covers the
name, scope, permissions and expiry: the same `client_id` with the same request
returns the existing key without a new secret, a different request answers
`409 conflict`.
The create response carries `api_key` (the bearer token) once; every later
response omits it. `effective_permissions` lists what the key can actually do
after scope intersection and opt-in rules.

## Messages

| Method | Path | Permission |
|---|---|---|
| `GET` | `/inboxes/{inbox_id}/messages` | `message_read` |
| `GET` | `/inboxes/{inbox_id}/messages/search?q=` | `message_read` |
| `POST` | `/inboxes/{inbox_id}/messages/send` | `message_send` |
| `GET` | `/inboxes/{inbox_id}/messages/{message_id}` | `message_read` |
| `PATCH` | `/inboxes/{inbox_id}/messages/{message_id}` | `message_update` |
| `DELETE` | `/inboxes/{inbox_id}/messages/{message_id}` | `message_delete` |
| `POST` | `/inboxes/{inbox_id}/messages/{message_id}/reply` | `message_reply` |
| `POST` | `/inboxes/{inbox_id}/messages/{message_id}/forward` | `message_reply` |
| `GET` | `/inboxes/{inbox_id}/messages/{message_id}/raw` | `message_read` |
| `GET` | `/inboxes/{inbox_id}/messages/{message_id}/attachments/{attachment_id}` | `message_read` |

List filters: `limit` (1–100, default 50), `page_token`, `labels` (comma
separated), `before` / `after` (ISO-8601 or epoch), `q`, and the include flags
`include_spam`, `include_blocked`, `include_unauthenticated`, `include_trash`,
`include_held` (each also needs the matching label permission for an API key;
`held` needs `security_read`).

`POST .../messages/send` body:

```json
{
  "to": ["customer@example.com"],
  "cc": ["manager@example.com"],
  "bcc": [],
  "subject": "Your receipt",
  "text": "Thanks for your order.",
  "html": "<p>Thanks for your order.</p>",
  "labels": ["support"],
  "attachments": [{"filename": "receipt.txt", "content_type": "text/plain", "content": "<base64>"}],
  "headers": {"X-Campaign": "spring"}
}
```

`text` or `html` is required; when only `html` is sent the plain-text part is
derived from it. Attachments are base64 content (8 MiB each, content-addressed
by SHA-256); URL attachments are refused because this server does not fetch
remote files. `reply` accepts `text`, `html`, `reply_all`, `to`, `labels`,
`attachments`; replying to a message the inbox sent goes back to its
recipients. `forward` accepts `to`, `text` (a note above the quoted message),
`labels` and copies the original attachments.

`PATCH` on a message or thread takes `add_labels` and/or `remove_labels`; the
`trash` label maps to the thread's deleted flag. `DELETE` moves the message or
thread to trash.

**Message membership.** A message belongs to an inbox only when the message
itself addresses it (from, to, cc or bcc); a shared thread never exposes a
later message between two other parties. Thread reads return only the messages
that address the inbox.

Message fields include `message_id`, `thread_id`, `inbox_id`, `from`,
`from_name`, `to`, `cc`, `bcc`, `subject`, `text`, `html`, `labels`,
`timestamp`, `created_at`, `attachments`, `in_reply_to`, `references`,
`headers`, `size`, `folder`, `trust`, `trust_score`, `from_did`, `intent`,
`typed_intent`, `postage`, `capability`, `uid`, `flags`, `opened_at`,
`expires_at` and `security` (when a security verdict exists).

## Threads

| Method | Path | Permission |
|---|---|---|
| `GET` | `/inboxes/{inbox_id}/threads` | `message_read` |
| `GET` | `/inboxes/{inbox_id}/threads/search?q=` | `message_read` |
| `GET` | `/inboxes/{inbox_id}/threads/{thread_id}` | `message_read` |
| `PATCH` | `/inboxes/{inbox_id}/threads/{thread_id}` | `message_update` |
| `DELETE` | `/inboxes/{inbox_id}/threads/{thread_id}` | `message_delete` |
| `GET` | `/threads` | `message_read` |
| `GET` | `/threads/search?q=` | `message_read` |
| `GET` | `/threads/{thread_id}` | `message_read` |

Thread fields: `thread_id`, `inbox_id`, `subject`, `from`, `to`, `cc`,
`labels`, `message_count`, `timestamp`, `created_at`, `folder`, `starred`,
`archived`, `deleted`, `priority`, `quarantined`, `replied`, `snippet`, and
`messages` on a single-thread read.

Thread summaries are built only from the messages the caller may see: the
snippet, labels, message count and recipients never include a message that is
outside the inbox or hidden by label visibility, and thread search matches only
visible messages. A thread-wide `PATCH`/`DELETE` requires every message in the
thread to be visible to the caller (otherwise `403 forbidden`); label changes
that touch a restricted system label need the matching label permission.

## Allow and block lists

| Method | Path | Permission |
|---|---|---|
| `GET` | `/lists/{direction}/{type}` | `list_read` |
| `POST` | `/lists/{direction}/{type}` | `list_create` |
| `GET` | `/lists/{direction}/{type}/{entry}` | `list_read` |
| `DELETE` | `/lists/{direction}/{type}/{entry}` | `list_delete` |
| `GET` | `/inboxes/{inbox_id}/lists/{direction}/{type}` | `list_read` |
| `POST` | `/inboxes/{inbox_id}/lists/{direction}/{type}` | `list_create` |
| `GET` | `/inboxes/{inbox_id}/lists/{direction}/{type}/{entry}` | `list_read` |
| `DELETE` | `/inboxes/{inbox_id}/lists/{direction}/{type}/{entry}` | `list_delete` |

`direction` is `send`, `receive` or `reply`; `type` is `allow` or `block`.
An entry is a full address (`spam@example.com`) or a domain (`example.com`,
which also matches subdomains). `POST` takes `{"entry": "...", "reason": "..."}`
(`reason` optional, a string of at most 500 characters; any other type is
`400 invalid_parameter`); a duplicate entry is `409 conflict`.
The top-level `/lists/...` routes manage organization lists and require an
administrator or an organization-scoped key (`403 forbidden` for an
inbox-scoped key); the `/inboxes/{inbox_id}/lists/...` routes manage lists
scoped to one inbox.

Semantics:

* A **block** match blocks the message. A **block** wins over an **allow** at
  the same scope.
* An **allow** list takes effect as soon as it has an entry: any address that
  does not match an allow entry is blocked for that direction.
* The narrower scope wins: when an inbox-level list decides a message (a block
  match, an allow match, or an allow list that does not match), organization
  lists are not consulted.
* `receive` lists apply to first-contact inbound mail; `reply` lists apply only
  to inbound mail that is a reply (it carries `In-Reply-To` or `References`).
  The branches are separate, so an empty reply list allows every reply.
* Blocked inbound mail is still stored, labelled `blocked`, and fires
  `message.received.blocked` instead of `message.received`.
* Outbound mail to a blocked recipient (or outside a non-empty `send` allow
  list) is refused before send with `403 message_rejected`; a deactivated
  inbox is `403 inbox_deactivated`. The v1 send, reply and forward routes
  return that status and code unchanged.

## Spam and authentication labels

Inbound mail is scanned on delivery (`inbox/spam.py`):

* **Malware:** attachments with dangerous extensions (`.exe`, `.scr`, `.docm`,
  double extensions, executable MIME types) are rejected with
  `400 message_rejected` (`reason: virus_detected`); the message is not stored
  and the MX, SMTP and IMAP APPEND listeners and the v1 API attachment upload
  (send, reply, forward, drafts, scheduled sends) screen attachment metadata
  before any bytes are persisted, so a rejected attachment leaves nothing
  behind; the v1 API validates and screens the whole attachment batch before
  storing any of it, so a mixed batch with one malicious file stores nothing.
  The SMTP and MX listeners answer `550 5.7.1`. A store rejection keeps
  the store's HTTP status: `400` for `virus_detected`, `403` for list and
  deactivation refusals.
* **Spam:** a heuristic score (lure phrases, ALL-CAPS subject, exclamation
  marks, suspicious TLDs, many links, Reply-To mismatch, authority display
  names, hidden HTML text, dangerous attachments) at or above the threshold
  labels the message `spam` and fires `message.received.spam`. Lure phrases
  alone are capped below the threshold, so ordinary billing or support wording
  ("urgent", "invoice attached", "update your payment") is not spam without a
  corroborating signal such as a suspicious link or a header mismatch.
* **Unauthenticated:** when inbound verification runs and the sender fails
  authentication without a DMARC reject policy, the latest message is labelled
  `unauthenticated` and `message.received.unauthenticated` fires. Earlier
  messages in the thread keep their own labels and stay visible.

The system labels `spam`, `blocked`, `unauthenticated` and `trash` are hidden
by default. A key sees such a message only when it holds the matching label
permission (`label_spam_read`, `label_blocked_read`,
`label_unauthenticated_read`, `label_trash_read`) **and** the request passes
the matching include flag (`include_spam`, `include_blocked`,
`include_unauthenticated`, `include_trash`). This applies to every route that
returns or acts on a message — list, get, raw, attachment, update, delete,
reply and forward — not only to listings. Adding or removing a restricted
label through `PATCH` or `labels` on send/reply/forward requires the matching
label permission; the response to a label update shows the message with the
labels just added. `held` is the exception: it is managed only by the security
release endpoint, so generic label updates that add or remove it are `403
forbidden`.

## Security verdicts

| Method | Path | Permission |
|---|---|---|
| `GET` | `/inboxes/{inbox_id}/messages/{message_id}/security` | `security_read` |
| `POST` | `/inboxes/{inbox_id}/messages/{message_id}/security/release` | `security_release` (opt-in) |
| `POST` | `/inboxes/{inbox_id}/messages/{message_id}/security/feedback` | `security_feedback` |
| `GET` | `/security/events` | `security_read` |
| `GET` | `/inboxes/{inbox_id}/security/events` | `security_read` |

Every inbound message gets a security verdict (`inbox/security.py`):

* `allow` — nothing suspicious; delivered normally.
* `monitor` — spam heuristics or failed sender authentication; delivered with
  the `spam`/`unauthenticated` label and a `security.monitored` event.
* `hold` — prompt-injection content detected (instruction overrides, hidden
  or encoded text, unicode obfuscation); the message is stored with the `held`
  label, hidden from default list reads, and fires `message.received.held`.
  `held` is a restricted label: it needs `security_read` plus
  `include_held=true` on every route that returns or acts on the message
  (lists and direct reads alike). `held` is reserved for inbound security
  classification: generic label updates cannot add or remove it (`403
  forbidden`); only the audited release endpoint removes it.

A verdict object carries `message_id`, `thread_id`, `inbox_id`, `verdict`,
`status` (`none`, `monitored`, `held`, `released`), `score`, `reasons`,
`categories`, `evidence`, `created_at`, `updated_at`, `released_at`,
`released_by`, `release_reason`, `manual_override` and `feedback`. Message
views include the same object under `security`.

`POST .../security/release` requires a non-empty `reason` (≤ 1,000
characters) and the opt-in `security_release` permission; it sets `status` to
`released`, records `manual_override: true`, `released_by` and
`release_reason`, removes the `held` label so the message is delivered, and
appends a `security.released` event. Releasing a message that is not held is
`400 invalid_request`.

`POST .../security/feedback` takes `type` (`false_positive`, `false_negative`
or `confirmed`) and an optional `note` (≤ 1,000 characters); the entry is
appended to the verdict's `feedback` list and a `security.feedback` event is
recorded.

`GET /security/events` and `GET /inboxes/{inbox_id}/security/events` list
security events newest first, with `limit`, `before` and `type` filters
(`security.held`, `security.monitored`, `security.released`,
`security.feedback`).

## Webhooks and events

| Method | Path | Permission |
|---|---|---|
| `GET` | `/webhooks` | `webhook_read` |
| `POST` | `/webhooks` | `webhook_create` |
| `GET` | `/webhooks/{webhook_id}` | `webhook_read` |
| `PATCH` | `/webhooks/{webhook_id}` | `webhook_update` |
| `DELETE` | `/webhooks/{webhook_id}` | `webhook_delete` |
| `GET` | `/webhooks/{webhook_id}/deliveries` | `webhook_read` |
| `POST` | `/webhooks/{webhook_id}/test` | `webhook_update` |
| `GET` | `/events` | `webhook_read` |

A webhook subscription names a URL, the event types it wants and optionally
the inboxes it watches. `POST /webhooks` body:

```json
{
  "url": "https://example.com/hooks/mail",
  "event_types": ["message.received", "security.held"],
  "inbox_ids": ["agent@dirgha.mail"],
  "description": "support inbox",
  "headers": {"X-Environment": "prod"},
  "enabled": true,
  "client_id": "hook-1"
}
```

`event_types` accepts exact names, `*` (everything) or a prefix wildcard such
as `message.*` or `message.received.*`. `inbox_ids` empty means every inbox.
`headers` holds at most 10 custom single-line headers; managed headers (`Host`,
`Content-Length`, `Content-Type` and every `X-Machine-Mail-*` header) are
refused case-insensitively, and custom headers never replace the generated
signature headers. The response carries `secret` (a `whsec_...` signing key)
once; every later response omits it. `client_id` makes creation idempotent:
the same request (including `enabled`) returns the original subscription with
`200` and no secret, a different request under the same `client_id` is
`409 conflict`. An inbox-scoped key can only create webhooks scoped to its own
inbox. `PATCH` validates every field before applying any of them and rejects
unknown fields.

Subscribing to an event type requires the read permissions that event exposes:
`message.received`, `message.sent` and `message.replied` need `message_read`;
`message.labeled` and `message.deleted` carry the full label list and need
`message_read` plus every label read permission (`label_spam_read`,
`label_blocked_read`, `label_unauthenticated_read`, `label_trash_read`,
`security_read`); `message.received.spam` and `message.received.blocked` need
`message_read` with both `label_spam_read` and `label_blocked_read`;
`message.received.unauthenticated` needs `label_unauthenticated_read`;
`message.received.held` needs `security_read` with `label_spam_read` and
`label_blocked_read`; `message.received.monitored` and `security.*` need
`security_read`; `inbox.*` needs `inbox_read`; `api_key.*` needs
`api_key_read`; `guard.*` needs `guard_read`; `webhook.test` needs none. A key
without those permissions gets `missing_permission` when it subscribes to a
matching pattern, and `GET /events` only returns event types the key may read.
The payloads of `message.received`, `message.sent` and `message.replied` never
include restricted system labels (`spam`, `blocked`, `unauthenticated`,
`trash`, `held`); those labels appear only in the events gated above. More
generally, a `message.received.*` payload drops any restricted label the
event's own permission gate does not cover and withholds the body `snippet`
when that happens: a held message later marked `unauthenticated` carries only
the `unauthenticated` label and an empty snippet in
`message.received.unauthenticated`, and a spam-labelled message is redacted
the same way.

Event types: `message.received`, `message.received.spam`,
`message.received.blocked`, `message.received.unauthenticated`,
`message.received.held`, `message.received.monitored`, `message.sent`,
`message.replied`, `message.labeled`, `message.deleted`, `security.held`,
`security.monitored`, `security.released`, `security.feedback`,
`inbox.created`, `inbox.updated`, `inbox.deleted`, `api_key.created`,
`api_key.revoked`, `scheduled.sent`, `scheduled.failed`, `scheduled.held`,
`guard.held`, `guard.refused`, `guard.approved`, `guard.rejected`,
`guard.failed`, `guard.policy_updated` and `webhook.test`.

Each delivery is a `POST` with a JSON body:

```json
{"id": "evt_...", "type": "message.received", "created_at": 1798390000, "inbox_id": "agent@dirgha.mail", "data": {"thread_id": "...", "message_id": "...", "from": "...", "to": "...", "subject": "...", "snippet": "...", "folder": "inbox", "labels": []}}
```

Headers: `X-Machine-Mail-Id` (delivery id), `X-Machine-Mail-Event`,
`X-Machine-Mail-Timestamp` (UNIX seconds) and
`X-Machine-Mail-Signature: sha256=<hex>`, an HMAC-SHA256 over
`"{timestamp}.{body}"` keyed with the subscription secret, plus any custom
headers. Verify with `inbox.webhooks.verify_delivery(body, timestamp,
signature, secret)`.

Delivery is asynchronous and never blocks mail handling. A failed delivery
retries with backoff (`INBOX_WEBHOOK_MAX_ATTEMPTS`, default 3; timeout
`INBOX_WEBHOOK_TIMEOUT`, default 5 s); a subscription that reaches
`INBOX_WEBHOOK_DISABLE_AFTER` failed deliveries (default 10) is disabled and
`PATCH {"enabled": true}` re-enables it and resets the failure count. Each
subscription keeps its last 50 deliveries (`GET .../deliveries`), and
`POST .../test` sends a synchronous `webhook.test` event and returns the
delivery record. Deliveries run on a bounded worker pool (4 workers, 100
pending); beyond that a delivery fails immediately with `delivery queue full`.

Destinations are checked on every attempt: the host is resolved once and
loopback, private, link-local, multicast, reserved and unspecified addresses
are refused (`destination not allowed`); the connection is then made to that
validated address with the original `Host` header and TLS server name, so a
second DNS answer cannot redirect the request (DNS rebinding), and redirects
are not followed. IPv6 literal hosts are bracketed in the `Host` header
(`[address]` or `[address]:port`). For local development against a loopback receiver set
`INBOX_WEBHOOK_ALLOW_PRIVATE=1` in the server environment.

Every event is also appended to a bounded polling log: `GET /events` lists
events newest first with `limit`, `type` (exact or wildcard), `inbox_id`,
`before` and `after` filters. An inbox-scoped key only sees its own inbox's
events, and any key only sees event types it holds the read permissions for.
Mail events are scoped by direction: inbound mail is attributed to every local
recipient inbox (To, Cc and Bcc), while sent mail and replies are attributed to
the sending inbox. A sent message with local Cc or Bcc recipients also emits
`message.received` for each of those local inboxes, independently of
`message.sent`. Label and deletion events fan out to every inbox the thread
belongs to (the sender for outbound threads, every local recipient inbox for
inbound threads, including after a reply is added to the thread), and a
deletion emits `message.deleted` only on the false-to-true transition, so
repeated deletes do not duplicate it. Events are
persisted with the mail state they describe.

## Drafts and scheduled sends

| Method | Path | Permission |
|---|---|---|
| `GET` | `/inboxes/{inbox_id}/drafts` | `draft_read` |
| `POST` | `/inboxes/{inbox_id}/drafts` | `draft_create` |
| `GET` | `/inboxes/{inbox_id}/drafts/{draft_id}` | `draft_read` |
| `PATCH` | `/inboxes/{inbox_id}/drafts/{draft_id}` | `draft_update` |
| `DELETE` | `/inboxes/{inbox_id}/drafts/{draft_id}` | `draft_delete` |
| `POST` | `/inboxes/{inbox_id}/drafts/{draft_id}/send` | `draft_send` |
| `GET` | `/inboxes/{inbox_id}/scheduled` | `message_read` |
| `GET` | `/inboxes/{inbox_id}/scheduled/{schedule_id}` | `message_read` |
| `DELETE` | `/inboxes/{inbox_id}/scheduled/{schedule_id}` | `message_send` |

A draft holds `to`, `cc`, `bcc`, `subject`, `text`, `html`, `labels`,
`headers`, `attachments`, `in_reply_to` and `references` and never sends mail
until `POST .../drafts/{draft_id}/send`. Creating or updating a draft checks
label permissions and attachment limits exactly like a send. `client_id`
makes draft creation idempotent. A draft response carries `draft_id`,
`inbox_id`, the message fields, `status` (`draft` or `sent`), `created_at`,
`updated_at`, `sent_at`, `sent_message_id` and `sent_thread_id`.

Sending a draft composes it through the same path as `messages/send` (list
checks, spam/security screening, webhooks and the inbox signature apply),
marks the draft `sent` and returns `draft`, `message`, `thread_id` and
`message_id`. The draft is claimed atomically (`status: "sending"`) before it
is composed, so concurrent sends of the same draft produce exactly one
message and the others get `409 conflict`; a failed send returns the draft to
`draft`. The `sending` claim is persisted before the message is composed and
the composed message carries an `origin` link to the draft: if the process
stops between composing and marking the draft sent, the next store open
reconciles it (a message with the draft's `origin` marks the draft `sent`
with its thread and message ids; otherwise the draft returns to `draft`).
Label permissions are re-checked at send time. When `in_reply_to`
names a message in the same inbox the draft is sent as a reply in that
thread; a message outside the inbox or hidden from the key is
`404 not_found`. Sending an already-sent draft is `409 conflict`; a draft
with no recipients is `400 invalid_parameter`.

Scheduling: `POST /inboxes/{inbox_id}/messages/send` with a future `send_at`
(ISO-8601 or epoch seconds, at most a year ahead) returns `202` with
`scheduled_send_id`, `status: "scheduled"`, `send_at` and the `scheduled`
record instead of sending immediately. A scheduled send carries the same
fields as a send (`to`, `cc`, `bcc`, `subject`, `text`, `html`, `labels`,
`headers`, `attachments`, `in_reply_to`, `references`) and `client_id`
idempotency; `in_reply_to` must name a message visible in the same inbox and
is preserved so the due send is appended to that thread. A background
scheduler flushes due sends once a second and starts on store open whenever
restored schedules exist. Each due send is claimed atomically before it is
composed and the claim is persisted, so concurrent flushes send it once; the
composed message carries an `origin` link to the schedule, and a schedule
left `sending` by an interrupted process is reconciled on the next store open
before the scheduler starts (message found: `sent` with its thread and
message ids; not found: back to `scheduled`). A compose that raises or
reports an error after committing the message is finalized as `sent` from
the origin link instead of `failed`. A send that fails (blocked
recipient, deactivated inbox, missing thread) is recorded as `failed` with
`error` and emits `scheduled.failed`. `DELETE .../scheduled/{schedule_id}`
cancels a scheduled send (`400 invalid_request` when it is not `scheduled`).
Outbound deactivation and send-list checks run for every locally authored
message over To, Cc and Bcc, whatever folder it lands in.

## Idempotency

Two mechanisms make retries safe:

* **`Idempotency-Key` header** on any `POST`, `PATCH` or `DELETE` under
  `/api/v1/`: the first successful response is stored for 24 hours under the
  caller and key; the same key with the same request replays the stored
  status and body, a different request under the same key is
  `409 idempotency_conflict`, and an empty header is
  `400 idempotency_key_empty`. Keys are scoped per caller (API key or
  administrator).
* **`client_id` body field** on `messages/send`, `messages/{id}/reply`,
  `messages/{id}/forward`, draft creation and scheduled sends: the same
  `client_id` with the same request returns the original result (including
  the original `202` for a scheduled send, even after it has been sent), a
  different request is `409 conflict`.

Both mechanisms reserve the key atomically before the handler runs: a
concurrent duplicate of an in-flight request is `409 idempotency_in_progress`
and a failed request releases the key so it can be retried. Before an
`Idempotency-Key` response is replayed, the route's own authorization runs
again (permission, inbox scope, webhook or thread visibility), so a key whose
permissions were revoked or narrowed cannot keep reading a cached response.

## Send guard

| Method | Path | Permission |
|---|---|---|
| `GET` | `/guard/policy` | `guard_read` |
| `PATCH` | `/guard/policy` | `guard_update` |
| `GET` | `/guard/holds` | `guard_read` |
| `GET` | `/guard/holds/{hold_id}` | `guard_read` |
| `POST` | `/guard/holds/{hold_id}/approve` | `guard_update` |
| `POST` | `/guard/holds/{hold_id}/reject` | `guard_update` |

Every outbound send (a new message to an external recipient or a reply) is
evaluated against the send guard policy before it is stored. The policy is
organization-wide with optional per-inbox overrides:

```json
{
  "enabled": true,
  "paused": false,
  "max_sends_per_hour": 100,
  "max_sends_per_day": 1000,
  "max_recipients_per_message": 50,
  "max_messages_per_thread_per_hour": 10
}
```

`paused` is the kill switch: it refuses every outbound send with reason
`guard_paused`. The organization pause is authoritative — an inbox override
can pause its own inbox but can never unpause a paused organization.
`enabled: false` turns the guard off. `max_recipients_per_message` refuses
with `recipient_limit`; `max_sends_per_hour` and `max_sends_per_day` refuse
with `rate_ceiling` and `daily_budget`; `max_messages_per_thread_per_hour` is
loop detection — when the inbox has already sent that many messages to the
same recipient in the last hour the send is held for approval with reason
`loop_detected`. A `null` limit disables that check. Budgets count only
outbound mail (messages in Sent and replies) created inside the window, never
inbound mail or future-dated messages, and every recipient check covers To,
Cc and Bcc.

`GET /guard/policy` returns `policy` (for `?inbox_id=` when given), `org` and
the per-inbox overrides in `inboxes`. An unknown `inbox_id` is `404 not_found`;
an inbox-scoped key is pinned to its own inbox (another inbox is `403
forbidden`) and only sees its own inbox in `inboxes`. `PATCH /guard/policy`
takes any subset of the policy fields plus an optional `inbox_id` to update
one inbox's override; an inbox-scoped key can only change its own inbox's
policy.

A decision has the shape:

```json
{"decision": "allow | hold_for_approval | refuse", "reason": "ok | guard_disabled | guard_paused | recipient_limit | rate_ceiling | daily_budget | loop_detected | hold_limit", "message": "...", "evidence": {}}
```

A refused send returns `403 message_rejected` with `reason` and `decision` on
the error object. A held send returns `202` with `held: true`, `hold_id` and
`decision`; nothing is sent until a key with `guard_update` calls
`POST /guard/holds/{hold_id}/approve` (the message is then sent with the
guard bypassed, its original folder and outbound list checks preserved, and
the hold records `thread_id`, `message_id`, `decided_by` and `reason`) or
`POST /guard/holds/{hold_id}/reject` (the hold becomes `rejected`). Deciding
a hold that is not `pending` is `400 invalid_request`, and a hold is claimed
atomically before the send so concurrent decisions produce exactly one
message. The `approving` claim is persisted before the message is composed
and the composed message carries an `origin` link to the hold: a hold left
`approving` by an interrupted process is reconciled on the next store open
(message found: `approved` with its thread and message ids and the source
draft or schedule finalized; not found: back to `pending` with the decision
fields cleared). An approved hold whose send is refused (for example the
recipient was blocked in the meantime) becomes `failed` with `error`. A hold
whose source draft or scheduled send is missing or no longer `held` fails
with `message_rejected` instead of sending, and a pending hold whose source
is gone is marked `failed` on store open. Holds are persisted before the
`202` is returned. At most 500 holds are kept: adding a
hold prunes the oldest decided holds first, and when every hold is still
pending the send is refused with reason `hold_limit`. `GET /guard/holds`
lists holds newest first with `status`, `inbox_id` and `limit` filters; an
inbox-scoped key only sees its own inbox's holds. Guard events (`guard.held`,
`guard.refused`, `guard.approved`, `guard.rejected`, `guard.failed`,
`guard.policy_updated`) are recorded in the event log and dispatched to
webhooks.

A held draft or scheduled send keeps its source: the hold carries
`source_type` (`draft` or `scheduled`) and `source_id`. The draft or schedule
is `held` while the hold is pending; approval marks it `sent` with the
resulting `thread_id` and `message_id`, rejection returns a draft to `draft`
and marks a schedule `failed` (`error: "hold rejected"`), and a failed
approval does the same. A held draft cannot be deleted (`409 conflict`):
approve or reject its hold first. A held scheduled send emits
`scheduled.held`; its approval emits `scheduled.sent` and its rejection
`scheduled.failed`. On store open, a `held` draft or schedule with no active
hold returns to `draft` or `scheduled`, and a `sending` one with an active
hold becomes `held`.

## Organization

`GET /organizations` (`org_read`) returns the organization id, inbox count,
usage counters, and the permission catalog with groups and opt-in flags.

## Pagination

List responses carry `count` (the number of items in this page) and, when more
items exist, `next_page_token`. Pass it back as `page_token` until it is
absent.

## Errors

Every v1 error is one JSON object:

```json
{"code": "missing_permission", "message": "This API key lacks the message_send permission.", "fix": "Create a key with this permission, or use an organization key."}
```

| Code | Status | Meaning |
|---|---|---|
| `invalid_request`, `invalid_json`, `missing_parameter`, `invalid_parameter`, `idempotency_key_empty`, `message_rejected` (malware) | 400 | The request is malformed, a field is missing, or an attachment was rejected as malware |
| `unauthorized`, `invalid_api_key` | 401 | Authentication is missing or the key is not valid |
| `forbidden`, `missing_permission`, `message_rejected` (list or deactivation), `inbox_deactivated`, `limit_exceeded` | 403 | The caller cannot do this |
| `not_found` | 404 | The resource does not exist or is not visible to this key |
| `method_not_allowed` | 405 | Wrong method on a known route; the response carries an `Allow` header |
| `conflict`, `idempotency_conflict`, `idempotency_in_progress` | 409 | The request conflicts with current state, a reused idempotency key, or a duplicate request still in flight |
| `payload_too_large` | 413 | Body or attachment over the limit |
| `rate_limit_exceeded` | 429 | Slow down; honour `Retry-After` |
| `internal_error` | 500 | Retry; check the server log if it repeats |

## Persistence and migration

Inbox resources, API keys and settings live in the store snapshot under the
`inboxes` key (schema version 3); allow/block lists live under `lists`,
security verdicts and events under `security`, webhook subscriptions,
deliveries and the event log under `webhooks`, drafts, scheduled sends and
idempotency records under `drafts`, `scheduled` and `idempotency`, and the
send guard policy and holds under `guard`. A
version-2 database migrates forward on open (`inbox/migrations.py`,
`migrate_2_to_3`); an older build refuses a version-3 snapshot instead of
dropping the new state. Top-level snapshot keys this build does not know are
carried through a save unchanged.

## Verification

```bash
python3 -m unittest tests.test_inbox_api_v1 tests.test_inbox_lists tests.test_inbox_security tests.test_inbox_webhooks tests.test_inbox_drafts tests.test_inbox_guard tests.test_migrations
```

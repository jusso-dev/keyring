# Data design

Keyring uses Key Vault as its system of record. The table below covers server memory and browser storage. Vault tags, role assignments, optional shared write claims and exported audit events have separate lifetimes in Azure.

## What is held and where

| Data | Where | Lifetime | Notes |
|---|---|---|---|
| Session ID | Browser cookie (`__Host-` prefixed over HTTPS, http-only, `SameSite=Lax`) | Valid until lock, sign-out, idle expiry or the maximum lifetime, whichever comes first | A random 256-bit value. The only thing the server knows the browser by |
| The person's access token for Keyring's API, refresh token, ID token claims (`oid`, `tid`, UPN, `acrs`, `auth_time`) | Server memory, in the session | The session | `AccessToken` and `Secret` wrappers print `[redacted]` and are zeroised when dropped |
| Exchanged OBO tokens (Key Vault, ARM, Log Analytics, and Microsoft Graph with sharing on) | Server memory, per session, per resource | Until five minutes before expiry, or the session ends | Never shared between sessions |
| Each vault's item list (names and properties) | Server memory, per session | 60 seconds; dropped by a form post to that vault | The `Item` type has no field for a value. A partly read vault isn't kept |
| Where each page of a secrets list starts | Server memory, per session | Until the cache expires, the session ends, another vault opens or someone posts a form to that vault | Key Vault's own next-page links, for one vault, at most 256 |
| The vaults the person can see | Server memory, per session | 60 seconds; dropped after a PIM change, and when My access is opened | Names, IDs, tags and settings from Resource Graph. An empty or partial list isn't kept |
| Permission hints per scope | Server memory, per session | 5 minutes; dropped after a PIM change, and when My access is opened | Only a hint. At most 500 scopes |
| One-use form IDs | Server memory, per session | The session, the last 100 | So that a reloaded page of results doesn't do its work twice |
| Pending certificate upload or secrets import | Server memory, per session | 10 minutes, or until used, cancelled or the session ends | Held as `Secret`, zeroised when dropped |
| Last vault used | Server memory, per session | The session | Only for navigation links; handlers never act on it |
| Which items are being changed | Server memory, or one blob each in Keyring's storage container with several copies | Until the change is answered; 5 minutes when nobody can tell how it went, an hour for a certificate request | The vault and item, hashed. With who tried an item without result in the last 30 seconds |
| Sign-in state (state, nonce, PKCE verifier, return path) | Sealed cookie | 10 minutes, checked on the server | AES-256-GCM, key from `SESSION_SECRET` |
| One-off messages | Sealed cookie | One minute, checked on the server | |
| Discovery document and signing keys | Server memory, shared | One hour | Public data |
| Managed identity tokens | Server memory, per audience | Until five minutes before expiry | Held as `Secret` |
| Audit sink queue | Server memory | Up to 10,000 events; sent every 5 seconds or at 500 | Each event is already on standard output |
| Email queue | Server memory | Up to 1,000 emails; each given up five minutes after its first try, or 65 while the email service says that its own limit is reached | |
| Email rate limit counts | Server memory | One-hour fixed window, at most 10,000 pairs | Counted by mailbox |
| Refusal counter for health notices | Server memory | 15 minutes per person or IP, at most 10,000 keys | Counts only |
| Event Grid dedupe | Server memory | 24 hours per vault, item, version and event type, at most 10,000 | Full means 503, never dropping an old entry |
| Access request limit | Server memory | One hour per person, vault and role; at most 10 live per person and 10,000 keys | Full of live keys refuses a new request rather than forgetting one |
| Watched-read count per item | Server memory | One hour, at most 4 emails per item and 10,000 items | Full of live entries means a new item isn't emailed |
| Share picker count per session | Server memory | One minute, 30 searches, at most 10,000 sessions | Counts only; the search text is never kept |
| Emergency account sign-in banner and count (`emergency_used`) | Server memory, shared | Lifetime of the process | Last UTC time and sign-in count for `KEYRING_EMERGENCY_ACCOUNT_OID`; resets on restart |
| Anonymous audit omission counter (`anonymous_audit`) | Server memory, shared | Lifetime of the process | Count of excess anonymous failures/redirects omitted above 60 per minute; resets on restart |
| Pinned and recently opened items | Browser `localStorage`, key `keyring.pins` | Until you sign out, choose **Clear** or the browser detects that the session has ended | Kind, vault, item name, local path. Never a value, version, tag or token. At most 50 pinned and 10 recent |

A restart clears server memory. Everyone signs in again, pending import and certificate previews disappear, the emergency break-glass banner and anonymous omission counters reset, and access request and watched-read counts reset. An expiry email or client secret notice can repeat. When the browser next requests a protected page with the old session cookie, the sign-in page clears pinned and recently opened items from local storage.

Finish imports and certificate uploads before changing settings that trigger a restart. Queued email and queued audit events can be lost if shutdown ends before delivery. After signing back in, reload forms and check interrupted writes in the vault before retrying. Follow the [restart and recovery instructions](../deploy.md#session_secret).

**Azure holds shares.** A share is a role assignment or a PIM request in Azure. Keyring knows its own shares by fixed text it writes into the assignment's `description` or the PIM request's `justification`, `Shared by Keyring by <sharer object ID> until <DD-MM-YYYY>`, and by Azure's own record that the person it names made it. It reads both back from Azure each time.

## What Keyring excludes from its logs

These rules apply to Keyring's own logging. They do not prevent temporary handling in memory, storage in Key Vault or downloads to an authorised user's device.

- Secret values, including every field of a typed secret, generated values and imported values.
- Private keys and PFX passwords.
- Tokens of any kind, cookies, the session ID itself, `IDENTITY_HEADER`, the client secret and `SESSION_SECRET`.
- Request and response bodies, headers (but for the browser's user agent on audit events) and query strings (so search text and filters are never logged). That is Keyring's own log: a proxy or platform in front has its own, which can hold query strings. The App Service templates leave App Service's off.
- Azure's error messages (only the status and error code are kept).
- The description note and owner or notify addresses (personal data). `KEYRING_NOTIFY_AUDIT_RECIPIENTS=true` is the one opt-in that puts email recipients on `notify.*` events. Aside from `mailto:` links on pages that already show an address, the one place Keyring puts replaced or removed owner or notify addresses in a URL it builds is the bulk-change old-values CSV, embedded as a client-side `data:` download link so the server needs no separate CSV file and the download still works if the session expires; the browser sends it nowhere, though it may keep the `data:` link in its download history alongside the saved CSV file.
- The reason a person typed, except in their own audit event's `reason` field. An access request email quotes it only when no mail client could turn it into a link.
- Display names and addresses from Microsoft Graph (sharing): shown on the page and, cleaned and in their own field, in a share email; never logged or put in an audit event, which holds the object ID only.
- The share picker's search text.

`tests/no_secrets_in_logs.rs`, `tests/secrets_reveal_log.rs`, `tests/reason_log.rs` and the notify tests capture every log line at TRACE, in both text and JSON, through reveals, uploads, imports, generation, errors, descriptions, owners and email, and check that none of these appear.

## Tags Keyring reads and writes

Key Vault has no description or owner field. Keyring keeps these in ordinary tags. They show in the portal and CLI, anyone who can read an item's properties can read them, and each counts towards Key Vault's 15 tags per item. Every write reads the current tags, changes the one it owns and sends the whole set, because Key Vault replaces a version's tags as a whole.

| Tag | On | Written by Keyring | Rules |
|---|---|---|---|
| `description` | Secret, certificate, key | Yes, from the Description field, import column or bulk change | At most 256 UTF-16 code units. No control or invisible format characters; line breaks kept as `\n`. Never logged. Empty removes it (`src/description.rs`) |
| `owner` | Secret, certificate, key | Yes, from the Owner field | One plain `local@domain` address, held to `KEYRING_NOTIFY_ALLOWED_DOMAINS` when set. A value set elsewhere that Keyring wouldn't write is shown and kept byte for byte (`src/owner.rs`) |
| `notify` | Secret, certificate, key | Yes, from the Notify field | Up to 5 addresses separated by commas, within 256 characters |
| `keyring-owners` | Vault (ARM tag) | No, read from Resource Graph | Addresses separated by commas or semicolons, up to 20 shown. Vault health warns when missing. The recipients of access requests, delete, purge, bulk change and role-use emails |
| `keyring-reveal` | Secret, certificate | Yes, from the Reveal limit control only, never a tag row, import file or bulk change | `copy-only` hides Show value but keeps Copy; `none` refuses reveal, Copy and copy to another vault, and on a certificate the private key download. The name is matched in any case and with spaces around it; any value other than `copy-only` and `none` counts as `none`, is shown with a note and kept. A check takes the stricter of the current version's and the acted-on version's tags. New versions made by Keyring carry the stricter limit. A Keyring control, not a Key Vault one (section 8.4) |
| `rotation`, `rotation-last`, `rotation-status` | Secret | No | Untrusted text: cleaned, cut to 64 characters, escaped, shown as unknown when malformed (`src/rotation.rs`, `docs/rotation.md`) |

`description`, `owner`, `notify` and `keyring-reveal` never appear as tag rows and can't be added as ordinary tags; a row named one of them, even with spaces around it, is refused with a pointer to its field.

### Content types Keyring writes

Typed secrets use the content type `application/vnd.keyring.<type>+json;v=1` (`login`, `database`, `api-key`, `ssh-key`) and a compact JSON value with every field in a fixed order. Nothing is stored outside Key Vault. Reading is strict and bounded: over Key Vault's 25,600-character limit isn't parsed, at most eight entries, and anything unexpected is shown as a plain value with a warning.

### Settings that act on values

- **Password policy** (`KEYRING_PASSWORD_POLICY`): rules for a value typed into a Password secret or a Login's password field, on create, Set a new value, import and Set across environments. The check runs in memory on the `Secret`; the refusal names the rule missed in fixed words, never the value or its length.
- **Owner rule** (`KEYRING_REQUIRE_OWNER`): a form that shows the Owner field refuses to save an item without an `owner` tag.
- **Reveal limit** (`keyring-reveal`): checked from the item's properties before step-up and the reason gate, so nobody is asked to step up for something that will be refused and `none` reads no value, then again on the value response. Loosening it needs step-up (when configured) and, with `KEYRING_REQUIRE_REASON=reveal`, a reason, as a reveal does.

## Keyring's audit event

Every audited request writes one `AuditEvent` (`src/audit/mod.rs`), schema version 1, to standard output and, with the sink on, to `KeyringAudit_CL`. Fields with no value are left out. Appendix B lists every action and reason code. [Reduced records](../deploy.md#audit-sink) omit personal IDs, names and free text from both destinations.

| Field | Holds |
|---|---|
| `kind`, `schema_version` | `audit`, `1` |
| `time`, `event_id` | UTC with milliseconds and a random UUID |
| `event_sequence`, `correlation_id` | Creation order in this process and the request number, or event ID for independent events |
| `actor_kind`, `audit_target` | User, service or unknown and a route pattern, policy snapshot or action code |
| `action`, `outcome`, `reason_code` | What was done; `success`, `denied` (Azure 401 or 403, a role request that PIM turned down, or Entra ID refusing the sign-in or a token), `refused` (Keyring's own check) or `failed`; Azure's error code or Keyring's reason, never Azure's message |
| `actor_oid`, `actor_tid`, `actor_upn` | From the verified ID token |
| `session_ref` | An HMAC of the session ID with a key derived from `SESSION_SECRET` |
| `client_ip`, `user_agent` | The socket peer, or `X-Forwarded-For` counted `KEYRING_TRUSTED_PROXY_HOPS` from the right; the user agent cut to 256 characters |
| `vault`, `item_kind`, `item_name`, `item_version` | What was acted on |
| `kv_request_id` | The last `x-ms-client-request-id` sent to Key Vault, or for a reveal or a private key download the one on the read of the value, to join with Key Vault's log |
| `reason`, `ticket` | When `KEYRING_REQUIRE_REASON` asked, a PIM justification, or why somebody asked for access |
| `role`, `role_scope`, `role_duration` | On `role.activate` and `role.deactivate`; `role` and `role_scope` also on `access.request`, `share.grant` and `share.revoke` (added to version 1) |
| `reveal_limit_from`, `reveal_limit_to` | On a save that asked to change `keyring-reveal`: `unset`, `copy-only`, `none` or `other`, never the stored text (added to version 1) |
| `share_principal_id`, `share_principal_type`, `share_until`, `share_path` | On `share.grant` and `share.revoke`: the object ID, `user`, `guest` or `group`, the end date (`YYYY-MM-DD`, grant only), `pim` or `plain`. Never a name or address (added to version 1) |
| `notify_type`, `notify_recipient_count`, `notify_recipients`, `notify_event_count` | On `notify.*` events (added to version 1) |
| `keyring_version`, `instance` | Keyring's version and a random ID for this run |

### The versioning rule

Adding an optional field, left out when not set, keeps the version, so a query on `schema_version == 1` still sees every row. Renaming or removing a field, or changing its meaning or type, is a new version with a CHANGELOG line. `tests/audit_events.rs` pins the version 1 names, lists the fields added since, and fails on a field in neither list; it also checks each added column is read with `column_ifexists` in the Sentinel parser.

### `KeyringAudit_CL` columns

`sink::COLUMNS` is the table's schema; a test checks `infra/modules/audit-sink.bicep` against it.

::: compact
| Column | Type | From | Column | Type | From |
|---|---|---|---|---|---|
| `TimeGenerated` | datetime | `time` | `ItemName` | string | `item_name` |
| `EventId` | string | `event_id` | `ItemVersion` | string | `item_version` |
| `SchemaVersion` | int | `schema_version` | `KvRequestId` | string | `kv_request_id` |
| `EventSequence` | long | `event_sequence` | `CorrelationId` | string | `correlation_id` |
| `ActorKind` | string | `actor_kind` | `AuditTarget` | string | `audit_target` |
| `Action` | string | `action` | `Reason` | string | `reason` |
| `Outcome` | string | `outcome` | `Ticket` | string | `ticket` |
| `ReasonCode` | string | `reason_code` | `Role` | string | `role` |
| `ActorObjectId` | string | `actor_oid` | `RoleScope` | string | `role_scope` |
| `ActorTenantId` | string | `actor_tid` | `RoleDuration` | string | `role_duration` |
| `ActorUpn` | string | `actor_upn` | `NotifyType` | string | `notify_type` |
| `SessionRef` | string | `session_ref` | `NotifyRecipientCount` | int | `notify_recipient_count` |
| `ClientIp` | string | `client_ip` | `NotifyRecipients` | string | `notify_recipients` |
| `UserAgent` | string | `user_agent` | `NotifyEventCount` | int | `notify_event_count` |
| `Vault` | string | `vault` | `WriterIdentityClientId` | string | the sender's identity |
| `ItemKind` | string | `item_kind` | `RevealLimitFrom` | string | `reveal_limit_from` |
| `SharePrincipalId` | string | `share_principal_id` | `RevealLimitTo` | string | `reveal_limit_to` |
| `SharePrincipalType` | string | `share_principal_type` | `ShareUntil` | string | `share_until` |
| `SharePath` | string | `share_path` | `KeyringInstance`, `KeyringVersion` | string | `instance`, `keyring_version` |
:::

The writer columns are whatever the sender put there. Treat the table as written by whoever holds Keyring's identity, and check a row that matters against Key Vault's own log by `KvRequestId` (threat T6).

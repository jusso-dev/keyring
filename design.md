# Keyring web design

Keyring is a working inventory. A person should be able to scan names, find
the exceptions and see the consequence of an action before taking it.
Keep the Keyring mark and cobalt accent. Use white space to group controls,
a warm to cool tint for navigation, and hairlines to separate rows.

## Geometry

Use 4, 6, 8, 12, 16, 20, 24 and 32 px at the default text size. Keep
6 px inside a field, 16 px between fields and 32 px between sections.
A page has 24 px gutters, reduced to 16 px on a phone. The header is at
least 56 px high. The 224 px rail becomes one horizontally scrollable row
at 992 px and below. Keep every navigation link, its accessible name and current
state. Long identifiers may wrap. Only a table or the navigation row should
scroll horizontally.

## Colour

Cobalt marks the main action, links and focus. Reserve red for destructive
actions and problems, amber for attention and green for successful outcomes.
Every status includes words. An ordinary Active label uses neutral ink.
Use a shadow only for a floating menu or idle warning. The rail is the only
decorative gradient. Select arrows use two small strokes.

| Token | OKLCH | sRGB | Role |
| --- | --- | --- | --- |
| `--color-paper` | `oklch(100% 0 0)` | `#ffffff` | Paper |
| `--color-paper-2` | `oklch(96.4% 0.006 262)` | `#f1f3f7` | Paper 2 |
| `--color-surface` | `oklch(100% 0 0)` | `#ffffff` | Surface |
| `--color-rule` | `oklch(92% 0.006 262)` | `#e2e5e9` | Rule |
| `--color-rule-strong` | `oklch(63% 0.012 262)` | `#858991` | Rule strong |
| `--color-field-edge` | `oklch(61% 0.012 262)` | `#7f838b` | Input boundary |
| `--color-ink` | `oklch(19% 0.005 265)` | `#131416` | Ink |
| `--color-ink-2` | `oklch(45% 0.012 265)` | `#52555c` | Ink 2 |
| `--color-accent` | `oklch(48% 0.19 258)` | `#0056c5` | Accent |
| `--color-accent-strong` | `oklch(41% 0.18 258)` | `#0041a9` | Accent strong |
| `--color-accent-tint` | `oklch(95.5% 0.026 256)` | `#e5f1ff` | Accent tint |
| `--color-accent-rule` | `oklch(78% 0.09 256)` | `#91baf1` | Accent rule |
| `--color-accent-ink` | `oklch(100% 0 0)` | `#ffffff` | Accent ink |
| `--color-focus` | `oklch(48% 0.19 258)` | `#0056c5` | Focus |
| `--color-chrome` | `oklch(100% 0 0)` | `#ffffff` | Chrome |
| `--color-chrome-2` | `oklch(96.4% 0.006 262)` | `#f1f3f7` | Chrome 2 |
| `--color-chrome-border` | `oklch(92% 0.006 262)` | `#e2e5e9` | Chrome border |
| `--color-chrome-ink` | `oklch(19% 0.005 265)` | `#131416` | Chrome ink |
| `--color-chrome-muted` | `oklch(45% 0.012 265)` | `#52555c` | Chrome muted |
| `--color-chrome-link` | `oklch(48% 0.19 258)` | `#0056c5` | Chrome link |
| `--color-chrome-focus` | `oklch(48% 0.19 258)` | `#0056c5` | Chrome focus |
| `--color-rail` | `oklch(98.5% 0.004 70)` | `#fcfaf7` | Rail |
| `--color-rail-end` | `oklch(97.7% 0.007 290)` | `#f7f7fc` | Rail end |
| `--color-rail-hover` | `oklch(96% 0.004 280)` | `#f1f1f4` | Rail hover |
| `--color-rail-active` | `oklch(93% 0.006 280)` | `#e7e7ec` | Rail active |
| `--color-rail-ink` | `oklch(19% 0.005 265)` | `#131416` | Rail ink |
| `--color-rail-muted` | `oklch(45% 0.012 265)` | `#52555c` | Rail muted |
| `--color-rail-accent` | `oklch(19% 0.005 265)` | `#131416` | Rail accent |
| `--color-rail-rule` | `oklch(92% 0.006 262)` | `#e2e5e9` | Rail rule |
| `--color-ok` | `oklch(43% 0.13 156)` | `#00632f` | Ok |
| `--color-ok-tint` | `oklch(96% 0.03 156)` | `#e3f8e9` | Ok tint |
| `--color-ok-rule` | `oklch(80% 0.08 156)` | `#93cea8` | Ok rule |
| `--color-warn` | `oklch(47% 0.13 62)` | `#8c4500` | Warn |
| `--color-warn-tint` | `oklch(96.5% 0.036 82)` | `#fff2d9` | Warn tint |
| `--color-warn-rule` | `oklch(81% 0.095 75)` | `#e5b87a` | Warn rule |
| `--color-danger` | `oklch(50% 0.19 24)` | `#b71727` | Danger |
| `--color-danger-strong` | `oklch(42% 0.17 24)` | `#940018` | Danger strong |
| `--color-danger-tint` | `oklch(96.5% 0.02 22)` | `#ffefed` | Danger tint |
| `--color-danger-rule` | `oklch(81% 0.09 24)` | `#f6aaa5` | Danger rule |

### Contrast

The integration suite recomputes each WCAG ratio from the 8-bit sRGB colour.
Text needs 4.5 to 1 or better. Focus and meaningful graphical boundaries need
3 to 1. Test both ends of the navigation tint.

| Foreground | Background | Ratio | Where |
| --- | --- | --- | --- |
| ink / ink-2 / accent / accent-strong | paper / surface / paper-2 / accent-tint / warn-tint / danger-tint / ok-tint | 18.43 / 18.43 / 16.59 / 16.11 / 16.64 / 16.52 / 16.56 / 7.47 / 7.47 / 6.72 / 6.53 / 6.74 / 6.69 / 6.71 / 6.69 / 6.69 / 6.03 / 5.85 / 6.04 / 6.00 / 6.01 / 9.02 / 9.02 / 8.12 / 7.88 / 8.14 / 8.08 / 8.10 | Text, links, hints and hover |
| accent-ink | accent / accent-strong / danger / danger-strong | 6.69 / 9.02 / 6.63 / 9.24 | Filled buttons |
| ok | ok-tint / surface | 6.68 / 7.43 | Success |
| warn | warn-tint / surface | 6.39 / 7.08 | Attention |
| danger | danger-tint / surface / paper | 5.95 / 6.63 / 6.63 | Errors |
| chrome-ink / chrome-muted / chrome-link | chrome / chrome-2 | 18.43 / 16.59 / 7.47 / 6.72 / 6.69 / 6.03 | Header and global search |
| rail-ink / rail-muted / rail-accent | rail / rail-end / rail-hover / rail-active | 17.69 / 17.26 / 16.35 / 14.96 / 7.17 / 6.99 / 6.62 / 6.06 / 17.69 / 17.26 / 16.35 / 14.96 | Navigation |
| field-edge | paper / surface / paper-2 / chrome / chrome-2 / rail-active | 3.80 / 3.80 / 3.42 / 3.80 / 3.42 / 3.09 | Input edges including search and hover (3:1) |
| rule-strong / focus | surface / paper / paper-2 | 3.51 / 3.51 / 3.16 / 6.69 / 6.69 / 6.03 | Controls and focus (3:1) |
| ink-2 / accent | rail-active | 6.06 / 5.43 | Search hover text and focus |
| chrome-focus | chrome / chrome-2 / rail / rail-end / rail-active / rail-hover | 6.69 / 6.03 / 6.42 / 6.27 / 5.43 / 5.94 | Header and rail focus (3:1) |

### Dark screens

Follow the browser's dark preference on screen. Keep the existing light palette
for print and the standalone export. Report covers keep their brand colours
and light lettering. The same contrast thresholds and foreground/background
pairs above apply in both screen palettes. The integration suite checks them
from the stylesheet and verifies this copy.

```css
@media screen and (prefers-color-scheme: dark) {
  :root {
    color-scheme: dark;
    --color-paper: oklch(19% 0.012 262);
    --color-paper-2: oklch(27% 0.016 262);
    --color-surface: oklch(23% 0.014 262);
    --color-rule: oklch(39% 0.012 262);
    --color-rule-strong: oklch(69% 0.016 262);
    --color-field-edge: oklch(69% 0.016 262);
    --color-ink: oklch(96% 0.004 262);
    --color-ink-2: oklch(81% 0.014 262);
    --color-accent: oklch(79% 0.112 252);
    --color-accent-strong: oklch(88% 0.06 252);
    --color-accent-tint: oklch(29% 0.055 256);
    --color-accent-rule: oklch(60% 0.1 256);
    --color-accent-ink: oklch(16% 0.01 265);
    --color-focus: oklch(79% 0.112 252);
    --color-chrome: oklch(23% 0.014 262);
    --color-chrome-2: oklch(27% 0.016 262);
    --color-chrome-border: oklch(39% 0.012 262);
    --color-chrome-ink: oklch(96% 0.004 262);
    --color-chrome-muted: oklch(81% 0.014 262);
    --color-chrome-link: oklch(79% 0.112 252);
    --color-chrome-focus: oklch(79% 0.112 252);
    --color-rail: oklch(22% 0.016 262);
    --color-rail-end: oklch(20% 0.016 282);
    --color-rail-hover: oklch(27% 0.016 262);
    --color-rail-active: oklch(32% 0.035 260);
    --color-rail-ink: oklch(96% 0.004 262);
    --color-rail-muted: oklch(81% 0.014 262);
    --color-rail-accent: oklch(96% 0.004 262);
    --color-rail-rule: oklch(39% 0.012 262);
    --color-ok: oklch(83% 0.12 156);
    --color-ok-tint: oklch(28% 0.04 156);
    --color-ok-rule: oklch(63% 0.08 156);
    --color-warn: oklch(85% 0.12 80);
    --color-warn-tint: oklch(29% 0.04 70);
    --color-warn-rule: oklch(67% 0.08 75);
    --color-danger: oklch(78% 0.12 22);
    --color-danger-strong: oklch(86% 0.075 22);
    --color-danger-tint: oklch(28% 0.05 22);
    --color-danger-rule: oklch(62% 0.11 22);
  }
  /* Report covers keep their own print palette; chart bars stay visible on dark paper. */
  :root .report-cover { color: var(--color-ink); }
  .bar-report { fill: var(--color-accent); }
}
```

## Type and icons

Serve Geist for content and Inter for controls and badges from the app.
Use native fallbacks for uncovered scripts and monospace for technical data.
Keep all sizes in the exported type ramp. Regular text is 400, controls and
row labels 500, headings and key numbers 600. Use sentence case, normal
tracking and tabular figures. The main score is 38 px, page titles 20 px,
section headings 16 px, body text 14 px and supporting text 12 px.
Use the existing round-ended outline icons at 18 px. Icons supplement text.

## Lists and forms

Keep a compact breadcrumb and title with the description and About disclosure.
Give one primary action a solid fill. Use text and an icon for adjacent commands.
Use a soft fill for the current tab or view. Respect disabled and permission
states. Keep warnings visible before destructive actions.

Give text fields, search, selects and text areas a 1 px field-edge border,
including disabled fields. Keep the same edge on unchecked boxes and radios.
Keep the native check mark, the separate focus ring and system colours in
forced-colour mode. All six report themes use the same field colours.
Search keeps its fill, accessible label and 12 rem minimum where space allows.
Only search fields may use a placeholder. Keep common choices beside search.
Filter opens the remaining fields in the same GET form. Its count and removal
links describe the applied secondary filters. Removing one preserves the other
form parameters and returns focus to Filter. Keep Apply, Clear where available, and server-side validation
usable without scripts. Open the disclosure when a field inside has an error.
Let the server check days even when the panel is closed. Focus invalid days
or the form error summary on return, including when scripts are off.

Inputs, selects and toolbar buttons measure at least 38 px high. Inset select
arrows from the right edge. Put the label, help and error in the same column
as the field. Pair dates only when both fit. Group long forms on one bordered
surface with section dividers. Put the generator note below its action.

Tables use horizontal rules and a 44 px minimum body row. Headers are muted
and row names lead. Preserve captions, row and column headers, named scroll
regions and the print view. Status labels use a soft fill, 4 px corners and
no border except in forced colours. A status label may wrap when space runs
out. Cards have 12 px corners, summary cards 16 px, fields 8 px and buttons
6 px. Keep empty states specific and recovery actions available.

## Patterns

### Reveal (secret value and generator)

- The value sits in a bordered mono well: paper-2, 1px rule-strong border,
  6px radius, mono at `--text-mono`.
- Copy, Show for longer and Hide sit in one row under it.
- The copy status shows as a neutral chip once it has words, so "Copied" is a
  clear label beside the buttons.
- The countdown is text with a clock glyph and tabular figures: "Hiding in 30
  seconds." The words are unchanged.
- A quiet note says the read is recorded: Keyring logs it, and the vault's
  audit log shows it if the vault sends its logs to Log Analytics. It names
  "Who used it" on the secret's page rather than adding another link to the
  panel. Every way off the page waits for the clipboard clear after a copy
  (static/app.js), so Hide stays the panel's one exit. Generator values aren't
  read from a vault, so the generator has no such note.
- A typed secret (Login, Database, API key, SSH private key) shows one
  labelled well per field, each with its own secondary "Copy <field>"
  button under it; Show for longer and Hide stay in the one row below.
  A line above says every field is part of the value. Database connection
  strings sit in a closed `<details>` after the fields. A typed value
  that doesn't match its type shows as the plain well with a warn notice.
- The create form picks the type from a row of plain links ("Type of
  secret"), the current one bold with `aria-current`. Password and key
  fields are masked inputs; every field follows the usual label, help and
  error pattern.
- With `KEYRING_PASSWORD_POLICY` set, the Password value box and a Login's
  password field get a second field help line, after the usual help, that
  says what the policy asks for and that the Azure CLI and portal don't
  apply it. On the plain Value box it adds that every plain value is
  checked as a password, and to choose the type that fits for a key, PEM
  block or connection string. A policy error is an ordinary field error on
  that field.
- The import preview says once, above the table, what the policy asks
  for. A row that misses it is "Can't import" with fixed words that name
  no rule.
- Values are hidden in print.

### Expiry dashboard

- Count tiles first: one per group (Expired, Next 7 days, 8 to 30 days, 31 to
  90 days, More than 90 days, No expiry set). Each tile shows its count as a
  figure with the group's tone, then its label. Tiles with items
  link to their section; empty tiles are plain.
- The tile figure is the one place the badge element is drawn larger: it is a
  count, not a status, with a text label.
- Then a table per group, most urgent first. No charts, no score.
  Each shows its first 100 rows, with "The first 100 of N." and a Show all
  link in a `p.pager` under the table. The link opens the group on its own,
  with the usual pager and a "Show every group" link under the tiles.
- Before the groups, a "Rotation failed" table (Name with the Failed
  badge, Vault, Rotated by, Last attempt, Open), only when a secret's
  `rotation-status` tag is `failed`, with a muted line saying it is what the
  tags say. On a secret's page the same tags show as one "Rotation" row in
  the fact list, after Tags, with the status badge and a muted note, when
  they say when it was rotated or how that went. A `rotation` tag alone is
  one tag among the others.
- Two views share the Expiry section: "By expiry date" (`/expiry`) and "By
  time since the value changed" (`/expiry/age`). A `p.view-switch` under the
  heading links the two, inside a `nav` labelled "Expiry views". The open
  view uses a soft fill, medium weight and `aria-current="page"`. The other
  is a normal link. Each has its own page and
  works without JavaScript.

### Age view

- The same layout as the expiry dashboard: the view switch, filters (vault,
  type, tag, Download CSV), notes on vaults not read, count tiles, then a
  table per band.
- Bands, oldest first: Over a year, 180 to 365 days, 90 to 180 days, Under
  90 days. A fifth, "Date not given", shows only when it has items. The
  Over a year tile is warn; the rest are neutral. Age is a prompt to
  rotate, never an error.
- Columns: Name, Value changed (date, "N days ago" muted, and the stale
  badge), Vault, Type, Owner, Tags. On this view and by expiry date, the
  date comes straight after the name, so a small screen shows both.
- Tables under one another (Expiry, Age, Search) share their column widths
  (`table.same-cols`), so the columns line up down the page.
- The stale badge, "Not changed in over a year" (or "over N days" when
  `KEYRING_STALE_AFTER_DAYS` isn't 365), is `badge-warn`. It shows in the
  Value changed cell on the age view and the secrets list, and beside the
  status badges on a secret's page. Never on an item managed by a
  certificate.

### Search

- A list page across vaults: heading, the search form (text, vault, type,
  status), then the notes on vaults not read, then one framed table per vault
  under an `h2` with the vault name in the UI font and its count.
- Rows use the same columns and status badges as each vault's own list.
- Before a search, and when nothing matches, an empty state says what to do.

### Audit

- Both views of a vault's audit open the same way, so the tabs don't move:
  the description with a link to the reports across every vault, the tabs
  with Download CSV alongside, then the filters and the count.
- One table. When (UTC), Who, What, Result, Item, From. Times are
  compact, tabular and don't wrap. Every cell is one line: What shows
  Azure's operation in plain words (the raw operation is in the CSV). Allowed and Accepted (202, queued by Key Vault) are ok-coloured
  text with a check glyph, Accepted with the status muted after it; Refused
  (401, 403) is an error badge; Failed (other 4xx, 5xx) is a muted badge;
  Unknown stays muted. One macro, `ui::audit_result`, draws the cell on every
  audit table.
- With `KEYRING_AUDIT_WORKSPACE_ID`, a `.view-switch` under the heading:
  "Key Vault's log" and "Keyring activity", the open one with
  `aria-current="page"`, as on the expiry views. Keyring activity is the
  same ledger with When (UTC), Who, What, Result, Item, Why, Ticket,
  From (From gives way in a narrow table, `col-p3`). What is the action's plain label ("Bulk change secrets", "Send
  email", "Revoke share") from `Action::label` in `src/audit/mod.rs`, the
  one place labels live; a test fails if an action has none. Labels name
  what was asked for, never how it ended ("Share secret", not "Secret
  shared"), because a refused or failed event has the same label and the
  Result column carries the outcome. The dotted code
  (`secret.bulk_update`) is in the Action filter's options and in Log
  Analytics. An event with no person is Who "Keyring" with a muted
  `badge-muted` "System" badge. Result: Done is an ok badge; "Denied by
  Azure" and "Refused by Keyring" are error badges; Failed is a muted
  badge. What shows the label in full, never cut, since labels are short.
  When Keyring refused, Why starts with the reason code in mono (so Result
  stays one narrow badge), then the reason. Why is
  the reason in full when short, otherwise a `details.cell-more` that opens
  to all of it; Ticket is its own column, so a long reason never hides it.
  Muted "None" when either is empty. The event is the only place these
  are shown, so they are never only cut.
- Times: `<time datetime>` with milliseconds kept when the log has them.
  A time that isn't a whole UTC time (`YYYY-MM-DDTHH:MM:SS`, an optional
  fraction, `Z`) is shown as it came, escaped, with no `<time>`; an empty
  one is muted "Not given".
- Across vaults (`/audit`): the fixed reports first, as a `.card-list` of
  links. The open one has `aria-current="page"`, the accent tint, an accent
  border and an underline, so it isn't colour alone. Put Download CSV beside the report heading. Then the same ledger
  table with a Vault column and a "Vault audit" link per row to that
  vault's own page. The refused report counts by person and vault, with the
  count in an error badge. Vaults and workspaces left out are warn notices
  listing each with its reason; vaults with no logging are a plain notice
  with a "What to ask for" hint.

### Vault health

- Filters (one vault or all, and Download CSV), a one-line summary of
  warnings and unknowns, then one table: a row per vault, a column
  per check, each cell a Pass, Warn or Unknown badge. A check left for the
  one-vault view has no column until a vault is picked.
- Under it, "What to look at": an `h3` per check that warns, with how many
  vaults, one sentence on why it matters and what to do, a link to
  Microsoft's guide, then the vaults, each a link to its own check. Advice
  is given once however many vaults it is for. Last, "Couldn't be checked":
  a line per reason with the checks and vaults it is for.
- No score, no chart and no totals per vault. Unknown never reads as a pass.
- On the vault list, the Audit logs column is plain "On", a warn badge
  "Off", or muted "Unknown" with the reason.

### Used by in the last 30 days

- A section at the foot of an item's page, and under the form on Set a new
  value, Roll back, Disable, Rotate and Delete, so the form comes first.
- One table: Who (sign-in name in the UI font; technical IDs in mono), Kind, Object ID,
  Last, Reads (Uses for a key), From (IP in mono, client info muted under
  it). Latest first.
- Nothing found is an empty state in neutral words, never a promise: "No
  secret reads found in the available logs for this period. Logs may be
  delayed or incomplete; check consumers before changing this secret." (key
  use or certificate private-key access in place of secret reads). A log
  that can't be read, or one with no events from the vault yet, is an
  empty state that says why and "This doesn't stop you making a change", with a "What to
  ask for" hint, or, when there is no hint, "Check what uses this ...
  before you change it." before it. It is never an error notice, because it never stops the
  action.
- Workspaces left out, workspaces with no events from the vault, and a
  partial answer are warn notices under the table.
- One short muted line under the heading says what it is, with "See every
  event" on a page that changes the item (the item's own page has the "Who
  used it" tab). The count line over the table says that anything listed may
  break if the item changes; it stays visible.
- Last, in every state, a closed `details.about`, "How this is worked
  out": what was looked at (workspaces answered of how many, the 30 days,
  the newest event) and what the log can't show.
### Access

- The vault's Access page: heading, a Download CSV link, a closed "How
  this is worked out" saying principals are object IDs with portal links
  and names aren't looked up, then one table: Who (object ID in mono, linked to the portal), Type,
  Role, Comes from. Eligible is a muted badge; "Can grant itself access" is
  a warn badge. Notes on what wasn't read are warn notices under the table.
- Access policy vaults: a sentence saying so, then a table of object
  ID and what each policy allows in plain words, with a warn badge "Reads
  secret values". Then the roles that can grant access.
- Each secret, certificate and key page ends with an Access section (`h2`)
  using the same tables: one short line ("Who can reach this secret.") and
  a link to the whole vault's Access page, then the count. Where the
  assignments come from (the item, the vault, its resource group, its
  subscription and any management group above it), how principals are shown and what "Can grant
  itself access" and "Eligible" mean sit in a closed "How this is worked
  out". Badges, empty states and notes stay visible.
- When it can't be read: an empty state with the reason and a "What to ask
  for" hint, never an empty table.

### Access review

- The vault's Access page and its Access review share a `.view-switch`
  under the heading: "Who has access" and "Access review", the open one
  with `aria-current="page"`, as on the expiry and audit views.
- Heading, one line on what it is, a Download CSV link, then three
  sections: Used by in the last 90 days (what couldn't be read as warn
  notices, with a "What to ask for" hint, then the muted coverage and
  limits line), Who has access to the whole vault (the Access page's own
  tables, once), then Items: one table. Name (row header, linked to
  the item), Type, Expires (the date, with an Expired badge when it has
  passed), Owner, Value changed, Used by (90 days), Access on this item,
  Rotation.
- A cell Keyring couldn't fill says muted "Not known", never blank and
  never "None". "None found" is muted, and only when the whole log was
  read. Item access is muted "As the vault", or "As the vault, and:" with
  the item's own assignments. Rotation uses the rotation badges, or muted
  "Not tagged".

### PIM activation

- On the 403 page, under "What to ask for": one sentence saying the person is eligible, and a primary "Activate {role}" button. Nothing else on the page changes.
- The activation form follows the other forms: breadcrumb, heading with the role muted, one sentence on what turning it on means, a warn notice when PIM needs approval (with approvers as PIM names them), the error summary, then How long (a select up to PIM's maximum), Why you need it (with the note not to type secrets or personal details), Ticket system and Ticket number, each marked optional unless PIM asks for it.
- The result is a narrow panel: "Role turned on" with Try again, "Waiting for approval" with a link to PIM in the portal, or "PIM didn't turn the role on" with ARM's code under "Details:".
- My access (on a narrow screen "Comes from" is a muted line under the role, so the button stays in sight): heading, one sentence, warn notices for anything not read, then tables, "On now" (Role with an ok badge "Activated", Comes from, Ends, a secondary Deactivate button), "Starting later" only when there is one (Role, Comes from, When it starts and ends, no button), "Eligible" (Role, Comes from, Eligible until, Activate, or a muted badge "On now", "Waiting for approval" or "Eligible from" a date) and "Waiting for approval" only when there is one (Role, Comes from, a muted badge). Empty states say what isn't there.
### Request access

- On the 403 page, only when no PIM Activate is offered: one sentence saying the person can ask the vault's owners and that Keyring can't grant access itself, and a primary "Request access" button. Nothing else on the page changes.
- The form follows the activation form: breadcrumb, heading "Request access" with the role muted, one sentence on who gets it, the error summary, then "For" (two radios, this item or the whole vault, only when the page was an item's), "Why you need it" with the note not to type secrets, and "Ticket" marked optional. Primary "Send request" and Cancel.
- The answer is a narrow panel "Your request was sent", the same for every accepted request, with Back and My access. A repeat within the hour gets a narrow panel "You've already asked". Neither names the owners.
- My access: a "Request access" heading, one sentence, and a list of "Request {role}" links, only when there is a role to request. Otherwise one muted line says to ask whoever looks after the vault, with a link to Access.

### Reason (KEYRING_REQUIRE_REASON)

- When a reason is asked for, the reveal form and each confirmation page get
  a plain text field, "Reason", with field help that says it's recorded with
  the person's name and not to type secrets, passwords or personal details.
  A "Ticket" field follows only when a ticket pattern is set, showing the
  pattern in mono.
- A form that reaches an action without it gets one narrow panel asking
  "Why ...?", with the usual error summary, the same button words as the
  form it came from, and Cancel. It never shows a secret value: a create or
  "set a new value" form, plain or typed, sends the person back to it
  instead.
- No new colours, badges or script. It works as a form post without
  JavaScript.

### Rollback, rotate

Read as "make a new version". The primary button is the accent, never danger.

### Copy to another vault

- A secondary "Copy to another vault" link button on a secret's page,
  disabled with the role named when the hints say the person can't read the
  value. Never shown for a certificate's backing secret.
- The form is one stacked form: a select of the vaults the person can see,
  the name, and a fieldset of plain checkboxes for what to bring, all ticked.
  It is a GET to the review, so nothing is read until the review.
- The review is a narrow panel: a `dl.props` of From and To, then one line on
  what is at the target (a warn notice for a new version, an error notice
  for a deleted name or a certificate's, with no copy button), and a bold
  "The value isn't shown". The primary button names the target vault.

### Change many at once

- The secrets, certificates and keys lists have a first column of plain
  checkboxes, each with a visually hidden "Select {name}" label. Above the
  table, a second toolbar (the `.filters` box, after the filter form, never
  inside it) holds "With selected": the change, the fields that change has
  and no others, and a primary **Review changes** button, disabled
  with the role as text when the hint says so.
- The review page is a table of names with a badge each (Will
  change, No change, Can't change, Not found) and a muted sentence saying
  exactly what happens. Show the checked new owner, notify list or description
  once above the table. Keep it out of the heading and button.
  The button is primary, or danger for disable, which
  also asks for the count typed. Cancel is a text link back to the list.
- The results page follows the import results: a count heading, an ok or
  warn notice, and a badge and reason per item. Results across
  environments have the notice too. What was asked for and wasn't done has
  the error badge: muted is for what needed nothing.

### Description (the `description` tag)

- Create and edit forms for secrets, certificates and keys have a
  **Description** textarea (optional) after the name, with field help that
  says it is saved as a tag anyone who can see the tags can read, and not to
  type secrets, passwords or personal details. A second help line under it
  says the 256-character limit; the script turns it into a count of
  characters left. It isn't a live region: it is read with the field.
- Certificates and keys get a secondary **Edit details** link button on
  their page, disabled with the role named like the others. Its form is the
  description, owner, notify and tag rows, and on a certificate the reveal
  limit.
- Detail pages show the description under the heading in ink-2, line
  breaks kept (`.item-note`). No label, no box.
- Lists have a Description column after Status, at `--text-caption`, cut to 80
  characters on one line with an ellipsis; the whole note is the cell's
  visually hidden text. "None" in muted when empty, like other cells.
- The tag rows and tag lists never show `description`, `owner` or `notify`.

### Owner and notify (the `owner` and `notify` tags)

- Every form with a Description field has **Owner** and **Notify** text
  inputs straight after it, each with help that says it is saved as a tag
  anyone who can see the tags can read. Owner is "(optional)" unless
  `KEYRING_REQUIRE_OWNER` is on, when its help says so instead. Notify says
  how many addresses it takes. No script.
- A value set elsewhere that isn't plain addresses gets a second help line
  under the field, in ink-2: it was set outside Keyring and is kept unless
  changed. It is read with the field.
- Errors sit under their own field, and name an entry by its place, never
  by quoting it.
- On an item's page, Owner and Notify are rows in the facts list. A parsed
  address is a plain link (`mailto:`); anything else is mono text with
  "(not a plain address)" in muted small text. "None" in muted when empty.
- Lists have an Owner column after Description, on one line with
  "(not a plain address)" as a muted caption suffix that doesn't wrap. The expiry and age pages have no Description column, but have
  an Owner column before Tags, styled the same (`td.owner-cell`), so
  addresses stay out of the Tags text and a link per address works. Notify
  is in their CSVs only: the pages have no room for up to five addresses.
- **Owned by me** is a checkbox inside **Filter**, with help below it.
- The vault list has an Owners column after Location, and its About says
  where the tag is set. Vault health has a "Named
  owners" column after the vault name, and an **Owners** check like the
  others.

### Reveal limit (the `keyring-reveal` tag)

- A **Reveal limit** select after Owner and Notify on a secret's create,
  Set a new value and Edit details forms, and on a certificate's Edit
  details. Never on keys. Options: No limit, Copy only, No reveal (the
  certificate's Copy only says it blocks the private key download). Help
  says what each does, that it is a tag, that the CLI and portal aren't
  limited, and that loosening it asks you to confirm it's you.
- A value set elsewhere adds a first option, "Keep as set elsewhere
  (treated as no reveal)", selected, and a second help line in ink-2
  quoting the tag as set. Same pattern as an odd owner.
- With `KEYRING_REQUIRE_REASON=reveal`, the Reason fields sit under the
  select, with a line saying they are only needed when loosening.
- The secret's page: `none` replaces the Show value form with a plain
  notice (no colour) saying why and what to use instead; Copy to another
  vault is left out. `copy-only` keeps the form, with a muted line above
  it and the button reading **Copy value**. Versions follow the same.
  A Reveal limit row sits in the facts list.
- The reveal page under `copy-only`: a notice under the Value heading
  saying the value isn't shown and is still sent to the browser; only the
  Copy buttons, the countdown and Hide show. No textarea, no Show for
  longer. Driven by markup only: the value is in hidden inputs the existing
  script already reads.
- A refused reveal, copy or download is the standard problem page,
  heading "Not shown in Keyring", with a Details line saying it is a
  Keyring control.
- A certificate with any limit: no **Download with private key** button,
  and a plain notice above the actions. Public downloads stay.

### Tags (rows, suggestions, links)

- On every form that sets tags, a `fieldset.tag-rows` with the legend
  **Tags (optional)**, a help line, then one row per tag: a name input and a
  value input side by side (`.tag-row`, wrapping on a small screen), each
  with a visible label "Tag n name" and "Tag n value", in the mono face.
  Three empty rows follow the item's tags. A row's error sits under its own
  input and the summary links to it.
- Tags a row can't show (a line break in them) are listed under the help
  line in mono, with a line saying they are kept as they are.
- Suggestions are native `<datalist>` dropdowns: no custom menu, no script
  needed.
- With the script, each row ends in a small secondary **Remove** button
  (its tag number visually hidden), and a small secondary **Add a tag**
  button follows the rows. Removing moves focus to Add; adding focuses the
  new name.
- On an item's page, tags are a wrapping list of `.tag` chips, each a link
  in ink with an accent border and underline on hover and focus. A tag the
  filter can't find again stays a plain chip.
- Filter boxes for tags (and the search box) suggest `name` and
  `name=value` with a `<datalist>`. Never `description`, `owner` or
  `notify`, though the filters find `owner` and `notify` when typed.

### Pinned and recently opened

- Kept in the browser by `static/pins.js`, never on the server. Without
  JavaScript, or when the browser refuses `localStorage`, nothing shows and
  nothing changes.
- A small **Pin** button (`button.pin-button`) sits in the title row of
  each vault list page (secrets, certificates, keys) and each secret,
  certificate and key page. It looks like a command bar button: no frame,
  a 14px accent star and the label. It has `aria-pressed` and a visually
  hidden item name. The star is an outline when off; pinned, it is filled
  and the button gets the accent tint and rule, so state isn't colour
  alone.
- The home page and the vault list show **Pinned** and **Recently opened**
  (last 10) in one compact white card straight after the page header
  (after the description and About, before the command bar), never above
  the description. Each is a caption-size `h2` and a wrapping row of
  resource-name links with the kind and vault muted after them. Only when
  non-empty.
- The card's last line, muted, says the list is kept in this browser only
  and is cleared on sign-out, with a **Clear** text button.

### Home overview and Executive reports

- **Home (`/`)** answers "what needs me today?" from metadata already read:
  Resource Graph and Key Vault's lists, never values. One line under the
  heading counts the secrets, certificates, keys and vaults. Then:
  - **Expiry**: six slim bars, each a link to the group it counts, with
    the figure and the label as text.
  - **Defender alerts**: how many are open in one sentence, and the most
    urgent in a table when there are any.
  - **Security posture**: the score, its badge, what it was worked out from,
    and a bar per control with "4 of 5" in words.
  - **Vaults to check first**: the riskiest vaults, with a link to each. What
    is wrong with all of them is one line over the table, and a row says
    only what is its own.
  Cards sit side by side from 48rem, each heading with one link to the page
  that has the rest. Colour marks what is wrong; what is fine is quiet.
- **Executive reports (`/reports/executive`)**: the settings on the left, a
  live preview beside them, and the downloads (HTML, which prints to PDF,
  CSV and JSON) in the command bar. Keyring keeps no report copy. The address
  contains the settings. "Leave Keyring's name off" removes the mark and the name.
- Report colours are a fixed enum (`ReportTheme` in `src/executive.rs`):
  `cobalt`, `navy`, `emerald`, `slate`, `burgundy` and `teal` in the address,
  Blue, Navy, Green, Grey, Burgundy and Teal on the page. They are static
  `.report-theme-*` classes here and fixed hex constants in the downloaded
  report, so no colour from the address reaches either. A cover is one flat
  colour.
- Charts are inline SVG, drawn on the server, `aria-hidden="true"
  focusable="false"`, and every number in one is in text beside it, so
  neither colour nor shape carries anything alone.

### Emails

- One layout for every kind (`templates/notify/notice.html`): a heading, the
  sentences, the facts as a two-column table (labels in ink-2, as in
  `dl.props`), a list of items when there are several, one link per line,
  and a footer that says why it came. No pictures, no logo, no button: a
  mail program may block them, and the words are enough.
- Mail programs ignore stylesheets, so styles are inline. The colours are the
  hex of the tokens above, and the sizes those of the ramp.

### Share picker

- On the Share form only, `static/share.js` turns the "Share with" box into
  a search. Results are a plain bordered list (`ul.share-results`) of
  `.button-link` rows under the box: the name and type in ink, the address
  muted after them. Picking one fills the box and a hidden object ID.
- A polite status line under the box says how many were found, or why the
  directory couldn't be searched. Without JavaScript the box takes an exact
  email address or object ID and nothing else changes.
- The secret's **Shared with** section is a table under Used by. A
  share past its date has the danger **Overdue** badge; Revoke is a
  secondary button that opens a typed-name confirmation.

## Interaction behaviours

`static/behaviors.js` adds keyboard behaviour to markup that already works
without script. The model is Vercel's UI SDK (github.com/vercel-labs/ui,
Apache-2.0, https://ui-sdk.dev/docs), re-implemented by hand: no npm, no
vendored code. Each behaviour attaches by a data attribute.

| Behaviour | Where | Keys | ARIA |
| --- | --- | --- | --- |
| Menu | `details[data-behavior="menu"]`: the More menu on secret, certificate and key pages | Enter or Space on the summary opens it and focuses the first item. Arrow Down or Up on the summary opens it at the first or last item. Arrow Up and Down, Home and End move between items, skipping disabled ones. Letters jump to the next item that starts with them. Escape closes it and returns focus to the summary. A click outside or Tab away closes it | A disclosure, not `role="menu"`: the items are links and forms, so they keep their own roles. The summary has `aria-expanded` |
| Combobox | The share picker's "Share with" box | Arrow Down and Up open the results and move the highlight. Enter picks the highlighted one. Alt+Arrow Down opens without moving, Alt+Arrow Up closes. Escape closes the list, then a second Escape clears the box. Tab closes it | `role="combobox"`, `aria-expanded`, `aria-controls`, `aria-autocomplete="list"` and `aria-activedescendant` on the box; `role="listbox"` on the list and `role="option"` with `aria-selected` on each result. The count is said in the existing polite status line |
| Focus recovery | Removing a tag row | Focus moves to the next row's Remove, else the one before, else Add a tag | None |
| Tabs | The tab strip on item pages | None added: Tab moves between them | A `nav` of links with `aria-current="page"`. They are links to separate pages, so this is navigation, not an ARIA tabs widget, and arrow keys are left to the browser |

- Without script, the menus are `<details>` elements, the share picker takes
  an exact email address or object ID, and tag rows post as they are.
- The highlighted option has a 2px accent outline and a tint, since focus
  stays in the box.
- The tag name and tag value pickers stay native `<datalist>` inputs: the
  browser already gives them a combobox role, arrow keys and Escape, with
  no script. `static/tags.js` only swaps a row's list.
- The vault switcher in the top bar is a link to the vault list, not a
  menu, so it needs no behaviour.
- The revealed value's Hide already moves focus to the Hide link
  (`static/app.js`), so it is unchanged.

## Motion

Only colour changes on hover, 120ms ease-out. No transforms, no reveals.
Focus rings appear at once. `prefers-reduced-motion: reduce` turns all
transitions off.

## Accessibility rules the stylesheet must keep

- `[hidden] { display: none !important; }`.
- A visible focus ring on everything focusable: 2px `--color-focus` with a
  2px offset; `--color-chrome-focus` in the top bar.
- Reflow at 320 CSS px. Grid tracks use `minmax(0, ...)`. `overflow-x: clip`
  on `html` and `body` as a backstop; tables scroll inside their wrapper.
- `forced-colors: active`: badges, tags and buttons get a `CanvasText` border,
  glyphs are drawn in `CanvasText`, and the current nav item, open tab and
  open view keep `Highlight` and an underline.
- The breadcrumb is a `nav` with `aria-label="Breadcrumb"`; its last item
  carries `aria-current="page"`. One h1 per page; headings in order.
- Targets are at least 24 by 24px. Menus are `<details>`, so they open with
  Enter or Space and need no script.
- Print (`@media print`) is for keeping a list or a review as a record.
  Revealed values are hidden, and so is everything that can only be pressed
  or opened. Every table shows all its columns and every name is whole. The
  filters that are on print as words, so part of a list is never taken for
  all of it. The page doesn't clip, so a browser can shrink it to the sheet.
- No inline styles, no `<style>` blocks, no fonts from other sites, no images or data: URIs. Icons
  are inline `<svg>` with `aria-hidden="true"` or CSS glyphs.

## What pages must share

The top bar, nav, tokens, type scale, badge vocabulary, table rules, button
voice and notice style. Pages differ only in which of the page types above
they are.

## Exports

### tokens.css

```css
:root {
  /* Surfaces */
  --color-paper: oklch(100% 0 0);
  --color-paper-2: oklch(96.4% 0.006 262);
  --color-surface: oklch(100% 0 0);
  --color-rule: oklch(92% 0.006 262);
  --color-rule-strong: oklch(63% 0.012 262);
  --color-field-edge: oklch(61% 0.012 262);
  /* Text */
  --color-ink: oklch(19% 0.005 265);
  --color-ink-2: oklch(45% 0.012 265);
  /* The one accent: cobalt blue */
  --color-accent: oklch(48% 0.19 258);
  --color-accent-strong: oklch(41% 0.18 258);
  --color-accent-tint: oklch(95.5% 0.026 256);
  --color-accent-rule: oklch(78% 0.09 256);
  --color-accent-ink: oklch(100% 0 0);
  /* Focus: >= 3:1 against paper, paper-2 and white with a 2px offset. */
  --color-focus: oklch(48% 0.19 258);

  /* The top bar and the navigation rail */
  --color-chrome: oklch(100% 0 0);
  --color-chrome-2: oklch(96.4% 0.006 262);
  --color-chrome-border: oklch(92% 0.006 262);
  --color-chrome-ink: oklch(19% 0.005 265);
  --color-chrome-muted: oklch(45% 0.012 265);
  --color-chrome-link: oklch(48% 0.19 258);
  --color-chrome-focus: oklch(48% 0.19 258);

  --color-rail: oklch(98.5% 0.004 70);
  --color-rail-end: oklch(97.7% 0.007 290);
  --color-rail-hover: oklch(96% 0.004 280);
  --color-rail-active: oklch(93% 0.006 280);
  --color-rail-ink: oklch(19% 0.005 265);
  --color-rail-muted: oklch(45% 0.012 265);
  --color-rail-accent: oklch(19% 0.005 265);
  --color-rail-rule: oklch(92% 0.006 262);

  /* Status tones: text, tint and rule */
  --color-ok: oklch(43% 0.13 156);
  --color-ok-tint: oklch(96% 0.03 156);
  --color-ok-rule: oklch(80% 0.08 156);
  --color-warn: oklch(47% 0.13 62);
  --color-warn-tint: oklch(96.5% 0.036 82);
  --color-warn-rule: oklch(81% 0.095 75);
  --color-danger: oklch(50% 0.19 24);
  --color-danger-strong: oklch(42% 0.17 24);
  --color-danger-tint: oklch(96.5% 0.02 22);
  --color-danger-rule: oklch(81% 0.09 24);

  /* Only for what floats over the page: a menu, the idle notice. */
  --shadow-md: 0 4px 12px oklch(17% 0.036 258 / 0.09), 0 1px 3px oklch(17% 0.036 258 / 0.05);

  /* Latin variable fonts with native fallbacks. Mono is for technical values and identifiers. */
  --font-body: Geist, system-ui, -apple-system, BlinkMacSystemFont, sans-serif;
  --font-control: Inter, system-ui, sans-serif;
  --font-mono: ui-monospace, "Cascadia Mono", Consolas, SFMono-Regular, Menlo, monospace;

  /* One type ramp, three weights: 400, 500 and 600. */
  --text-caption: 0.75rem;   --lh-caption: 1rem;       /* 12 / 16 */
  --text-body: 0.875rem;     --lh-body: 1.25rem;       /* 14 / 20 */
  --text-mono: 0.8125rem;    --lh-mono: 1.25rem;       /* 13 / 20 */
  --text-subtitle: 1rem;     --lh-subtitle: 1.375rem;  /* 16 / 22 */
  --text-title: 1.25rem;     --lh-title: 1.75rem;      /* 20 / 28 */
  --text-large: 1.5rem;      --lh-large: 2rem;         /* 24 / 32 */

  --text-nav: 0.9375rem;
  --text-metric: 2.375rem;  --lh-metric: 2.75rem;
  --text-control: 0.8125rem;
  --text-badge: 0.6875rem;

  /* Space within a field, between fields and between sections. */
  --space-field: 0.375rem;
  --space-card: 1.25rem;
  --space-3xs: 0.25rem;
  --space-2xs: 0.5rem;
  --space-xs: 0.75rem;
  --space-sm: 1rem;
  --space-md: 1.5rem;
  --space-lg: 2rem;
  --space-xl: 3rem;

  --radius: 6px;
  --radius-field: 8px;
  --radius-card: 12px;
  --radius-stat: 16px;
  --radius-sm: 4px;
  --control-h: 2.375rem;
  --control-h-sm: 1.5rem;
  --bar-height: 3.5rem;
  --nav-width: 14rem;
  --ease-out: cubic-bezier(0.2, 0, 0, 1);
  --dur: 120ms;

  font-family: var(--font-body);
  font-size: 100%;
  color: var(--color-ink);
  background: var(--color-paper);
  -webkit-font-smoothing: antialiased;
}
```

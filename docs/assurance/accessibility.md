# Accessibility test report

**Scope.** Keyring web application, including sign-in, authenticated pages, notices, error responses and executive HTML. The [WCAG 2.2](https://www.w3.org/TR/WCAG22/) target is levels A and AA. This is an engineering test record. It does not establish conformance. **Human screen-reader testing is not checked.** An accessibility tree can expose words that a particular screen reader does not announce.

## Results on 2 January 2027 AEDT

Tested the changes based on `dfdc507` using Playwright 1.66.1, Chromium 161.0.8219.4 and axe-core 4.14.1 on Apple silicon. The integration suite used generated data and local service substitutes. No client account or tenant was involved.

| Fixture | Requests | HTML responses | Light scans | Dark scans |
| --- | ---: | ---: | ---: | ---: |
| Populated | 186 | 157 | 157 | 157 |
| Empty | 186 | 162 | 162 | 162 |
| Key Vault denies access | 186 | 161 | 161 | 161 |
| Total | 558 | 480 | 480 | 480 |

All 960 scans completed without a reported violation. The contrast rule also returned incomplete results, so manual contrast review remains open. The counts include repeated pages and error responses. They do not count unique designs.

At 1280, 640 and 320 CSS pixels (100%, 200% and 400% zoom), both themes passed all three keyboard journeys. Escape restored focus to More. The revealed test value was absent before reveal, after Hide and from the printed text. A second tab saved a change. The first received HTTP 409, focused the conflict summary, exposed it in the accessibility tree and kept the current value separate from the draft. The review exposed labelled column and row headers. The scrolling region accepted arrow input where needed. The downloaded CSV contained the expected marking and item.

Each of four access review sheets had two markings in both themes. The revealed page and standalone report also passed the print check. The original fixed-position layout lost a marking at a page boundary. Repeating header and footer groups passed the same check. Dark report cover text initially failed contrast and passed after correction. These are Chromium results only.

The Sydney idle warning showed 2:59 am then 2:01 am on 4 April 2027, and 1:59 am then 3:01 am on 3 October 2027 using simulated clocks. The repeated hour is ambiguous without an offset. The browser displays local time according to its locale and zone. The application document language was `en-AU`. Review translated or agency-supplied content separately.

## Repeat the checks

Use an isolated local checkout with Rust, Node, npm and Poppler's `pdftotext`. Install the matching Chromium build if needed. Use synthetic fixtures only.

```sh
npx -y playwright@1.66.1 install chromium
cargo test --locked --test integration accessibility::
cargo test --locked --test integration design::
cargo test --locked --test integration markings
scripts/accessibility.sh
```

The browser runner starts a disposable server and mock dependencies on loopback. It reads the route inventory from the Rust router. It requests GET routes, submits invalid forms and sends empty forms with a valid token (except sign-out and Lock), then passes the HTML responses through a pipe to Chromium. Non-HTML responses and redirects are counted as requests, not page scans. Populated, empty and denied refer to fixture states. A page that never calls the vault may look the same in all three. An invalid submission does not exercise all successful operations. Use the separate interactive checks below for working forms.

## Evidence key

- **Routes** uses the application templates, the structural checks in `tests/integration/accessibility.rs` and the browser sweep in `tests/integration/browser_accessibility.rs`. The browser runs axe-core with WCAG A and AA tags through 2.2 in both colour schemes. The runner reports incomplete rules separately. Review these by hand.
- **Colours** uses the computed sRGB contrast of the foreground and background pairs in `design.md` in both palettes. The screen theme follows the operating system. Print and the standalone report have a fixed light background.
- **Keys** uses Chromium Tab, Shift+Tab, Enter, typing and arrow keys. Each run starts at the relevant URL and uses actual browser tab zoom. Test 100%, 200% and 400% in both themes. The Microsoft account chooser is a local stand-in.
- **Print** uses Chromium print-to-PDF with CSS margins, checks visible labels per sheet and looks for the synthetic revealed value in extracted text. PDF tagging, physical printers and downstream conversion are outside this test.
- **Time** checks the local idle warning using an Australian English browser and Australia/Sydney at both daylight saving transitions. Stored dates, expiry inputs, audit times and report generation times remain UTC.
- **Manual** means a human or assistive technology check is still needed. The public documentation site, real identity provider, client data, external email clients and accessibility of downstream CSV and JSON tools require separate evaluation.

## Human retest script

1. Start at the sign-in page with a return address for a synthetic secret. Tab to Microsoft sign-in, choose the test account and check the return destination. Check the value is absent before Show value. Reveal, check the field label, activate Hide and check that the value disappears. Repeat with Back, print preview and a timed clear. Check where focus lands.
2. Edit a description. In another tab save a different description for the same version. Back in the first tab submit the stale edit. Listen for the focused conflict summary, check the current value and draft are distinct, and reapply only the intended change. Check a required-field error and its link back to the field.
3. Open Access review. Navigate to the table region, scroll horizontally by keyboard where necessary, follow a row link and return. With a screen reader check the caption, name, column header and cell value together. Activate Download CSV and inspect the first record and column headings.
4. Repeat in light and dark modes at all three zoom levels. Check each focus indicator against the sticky bar, menus and idle warning. Check Stay signed in restores focus and confirm the warning is spoken once. Record OS, browser, assistive technology and versions, route, zoom, expected and observed results. Use NVDA with Firefox or Chrome and VoiceOver with Safari. Keep values, identifiers and credentials out of evidence.

## Criterion register

Results refer only to the stated scope. **Supports** requires observed behaviour for that scope. **Partly** means evidence is incomplete or an exception remains. **Doesn't support** records a confirmed failure. **Not checked** leaves the question open, including for features absent in these fixtures. The last column is a proposed retest date, not a completed test or agency deadline. Retest sooner after a relevant change. WCAG 2.2 removed 4.1.1 Parsing.

| Criterion | Level | Scope | Result | Exception or limit | Evidence | Retest |
| --- | --- | --- | --- | --- | --- | --- |
| 1.1.1 | A | Icons and charts | Partly | Check each chart alternative for equivalent meaning | Routes | 2027-02-01 |
| 1.2.1 | A | Recorded sound or silent video | Not checked | No player in tested app | Manual | 2027-02-01 |
| 1.2.2 | A | Recorded captions | Not checked | No recorded programme in scope | Manual | 2027-02-01 |
| 1.2.3 | A | Media alternatives | Not checked | No synchronised media in scope | Manual | 2027-02-01 |
| 1.2.4 | AA | Live captions | Not checked | No live presentation in scope | Manual | 2027-02-01 |
| 1.2.5 | AA | Recorded audio description | Not checked | No recorded video in scope | Manual | 2027-02-01 |
| 1.3.1 | A | Forms, headings and review tables | Partly | Verify spoken labels and header associations | Routes, Keys | 2027-02-01 |
| 1.3.2 | A | Reading sequence | Partly | Check responsive layout against speech order | Keys | 2027-02-01 |
| 1.3.3 | A | Directions and hints | Not checked | Review wording without visual cues | Manual | 2027-02-01 |
| 1.3.4 | AA | Orientation | Not checked | Rotate a touch device with a form open | Manual | 2027-02-01 |
| 1.3.5 | AA | Personal input purpose | Not checked | Review autofill semantics against the field owner | Manual | 2027-02-01 |
| 1.4.1 | A | Status, warnings and errors | Partly | Check chart meaning without colour | Keys, Routes | 2027-02-01 |
| 1.4.2 | A | Audio control | Not checked | No autoplay audio encountered | Manual | 2027-02-01 |
| 1.4.3 | AA | Body, link and state text | Partly | Check custom reports and incomplete contrast results | Colours, Routes | 2027-02-01 |
| 1.4.4 | AA | Text enlargement | Partly | Browser zoom tested, text-only zoom outstanding | Keys | 2027-02-01 |
| 1.4.5 | AA | Images containing text | Not checked | Check brand and chart imagery | Manual | 2027-02-01 |
| 1.4.10 | AA | Reflow at 320 CSS pixels | Partly | Check long names and all optional panels manually | Keys | 2027-02-01 |
| 1.4.11 | AA | Controls and focus rings | Partly | Inspect graphics, disabled controls and forced colours | Colours | 2027-02-01 |
| 1.4.12 | AA | Overridden text spacing | Not checked | Apply all four spacing overrides together | Manual | 2027-02-01 |
| 1.4.13 | AA | Hover and focus disclosures | Not checked | Check dismissal, pointer transfer and persistence | Manual | 2027-02-01 |
| 2.1.1 | A | Three keyboard journeys | Partly | Other actions and assistive input outstanding | Keys | 2027-02-01 |
| 2.1.2 | A | Keyboard escape from controls | Partly | Check menus, pickers and dialogs separately | Keys | 2027-02-01 |
| 2.1.4 | A | Single-character shortcuts | Not checked | Check custom shortcuts with speech input | Manual | 2027-02-01 |
| 2.2.1 | A | Idle and maximum time limits | Partly | Confirm extension and essential time exceptions with owner | Time | 2027-02-01 |
| 2.2.2 | A | Updates and moving content | Not checked | Check timed changes and live filters | Manual | 2027-02-01 |
| 2.3.1 | A | Flashing content | Not checked | No flash analysis performed | Manual | 2027-02-01 |
| 2.4.1 | A | Skip links and main regions | Partly | Check repeat navigation with assistive technology | Routes | 2027-02-01 |
| 2.4.2 | A | Page titles | Partly | Check distinctness and meaning across related tasks | Routes | 2027-02-01 |
| 2.4.3 | A | Focus order and recovery | Partly | Review all dialogs and post-navigation destinations | Keys | 2027-02-01 |
| 2.4.4 | A | Link purpose in context | Partly | Listen to repeated links in table rows | Routes, Keys | 2027-02-01 |
| 2.4.5 | AA | Navigation and search | Not checked | Map alternate paths for every eligible page | Manual | 2027-02-01 |
| 2.4.6 | AA | Headings and field labels | Partly | Check descriptive wording for uncommon forms | Routes | 2027-02-01 |
| 2.4.7 | AA | Visible focus | Partly | Visually inspect all indicators and forced colours | Keys, Colours | 2027-02-01 |
| 2.4.11 | AA | Focus obstruction | Partly | Viewport bounds alone cannot exclude overlays | Keys | 2027-02-01 |
| 2.5.1 | A | Complex gestures | Not checked | Test touch alternatives on devices | Manual | 2027-02-01 |
| 2.5.2 | A | Pointer cancellation | Not checked | Test release outside controls | Manual | 2027-02-01 |
| 2.5.3 | A | Visible and accessible names | Partly | Check voice commands for dynamic names | Routes | 2027-02-01 |
| 2.5.4 | A | Motion input | Not checked | No motion controls exercised | Manual | 2027-02-01 |
| 2.5.7 | AA | Dragging alternatives | Not checked | Check upload actions without dragging | Manual | 2027-02-01 |
| 2.5.8 | AA | Minimum target size | Partly | Review spacing exceptions and dense controls | Routes | 2027-02-01 |
| 3.1.1 | A | Rendered document language | Supports | Scope limited to English application pages and report | Routes | 2027-02-01 |
| 3.1.2 | AA | Language changes | Not checked | Check multilingual agency content | Manual | 2027-02-01 |
| 3.2.1 | A | Focus-triggered changes | Partly | Check every picker and custom widget | Keys | 2027-02-01 |
| 3.2.2 | A | Changes after input | Partly | Check filter updates and conditional steps | Keys | 2027-02-01 |
| 3.2.3 | AA | Consistent navigation | Not checked | Compare roles, vaults and inactive links | Manual | 2027-02-01 |
| 3.2.4 | AA | Consistent identification | Not checked | Compare repeated actions and icons | Manual | 2027-02-01 |
| 3.2.6 | A | Repeated help mechanisms | Not checked | Inventory support links and ordering | Manual | 2027-02-01 |
| 3.3.1 | A | Form and edit conflicts | Partly | Screen-reader error announcements unverified | Routes, Keys | 2027-02-01 |
| 3.3.2 | A | Instructions and labels | Partly | Check required formats against human understanding | Routes | 2027-02-01 |
| 3.3.3 | AA | Recovery suggestions | Partly | Review guidance for all Azure refusals | Keys | 2027-02-01 |
| 3.3.4 | AA | Changes and deletion | Partly | Confirm reversibility or review for every destructive action | Keys | 2027-02-01 |
| 3.3.7 | A | Repeated entry | Not checked | Walk all multi-step processes | Manual | 2027-02-01 |
| 3.3.8 | AA | Authentication | Partly | Agency sign-in, MFA and password manager remain untested | Keys | 2027-02-01 |
| 4.1.2 | A | Names, roles and values | Partly | Confirm assistive technology interaction for dynamic widgets | Routes | 2027-02-01 |
| 4.1.3 | AA | Status announcements | Partly | Check actual speech and repeated announcements | Time, Keys | 2027-02-01 |

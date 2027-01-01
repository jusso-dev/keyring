# Protective markings

An authorised deployment administrator can assign one marking to the whole installation. The default is off. Keyring does not classify content, inspect a value to choose a marking, enforce a clearance or approve the system for a classification. Do not switch this on until the agency owner has authorised the system, readers, destinations, printers, mail route and handling instructions. Keep data requiring different controls in separately approved environments.

## Configure and verify

Use the exact spelling and case below. Keep the colon and space for the sensitive option. A missing or empty setting leaves output unmarked. Unknown non-empty settings fail startup.

| Display and configuration | Email SEC field |
| --- | --- |
| UNOFFICIAL | UNOFFICIAL |
| OFFICIAL | OFFICIAL |
| OFFICIAL: Sensitive | OFFICIAL:Sensitive |
| PROTECTED | PROTECTED |

Use the setting for the deployment method already in use. For App Service, Container Apps and the VM, set `protectiveMarking` in the approved Bicep parameter file or `protective_marking` in Terraform variables. For direct configuration set `KEYRING_PROTECTIVE_MARKING`. Quote values containing spaces in shell commands. The following example is for an authorised test system.

```sh
export KEYRING_PROTECTIVE_MARKING='OFFICIAL: Sensitive'
```

Drain pending writes, notifications and audit delivery before changing configuration. Follow the [deployment procedure](../deploy.md) or [VM replacement procedure](../../infra/vm/README.md#changing-a-setting-or-the-image). Replacing a process ends its sessions. Apply the same value to every instance. Keep traffic fenced while old and new revisions disagree. A query parameter, report brand or user profile cannot override this setting.

1. In a test vault open sign-in, a populated list, an empty result and a missing item. Check the first and last visible marking, the application colours in light and dark mode and the keyboard skip link.
2. Produce the executive report with branding hidden. Open the standalone HTML file offline. Print a multi-page access review and the saved report. Inspect the top and bottom of **each sheet** and check the content fits between them. Check print preview of a revealed synthetic value for disclosure. Keyring generates no PDF file itself. Browser print-to-PDF and printer settings can crop or suppress margins. Block distribution if a mark is missing or content is cut off.
3. Check each consumer of CSV before enabling. Every generated CSV, including the bulk change download, gains a first record `Protective marking,OFFICIAL: Sensitive` followed by CRLF. Read the exact expected two-field record before parsing the original header and rows. Preserve the marking on copies. Imports still expect the original input format. Pre-existing files stay unchanged.
4. Verify the executive JSON and directory picker responses have a top-level string `protective_marking`. When off, the field and CSV preamble are absent. The setting does not modify protocol messages, signed content, JWK material, certificates, raw secrets, health checks, audit events, request logs or Azure diagnostics. Apply destination controls to those records separately.
5. With mail enabled, send a notice to an approved test mailbox and inspect the raw received message, the plain text, HTML and printed copy. Confirm the gateway preserves one consistent header. If any check fails, stop distribution and resolve with the system owner. A successful send request alone cannot prove delivery or marking preservation.

## Email

Keyring uses the preferred header form in section 7 of the [Australian Government Email Protective Marking Standard 2026](https://www.protectivesecurity.gov.au/publications-library/australian-government-email-protective-marking-standard-2026). The syntax version in that edition is 2025.1. The [Azure Communication Services send request](https://learn.microsoft.com/en-us/rest/api/communication/email/email/send?view=rest-communication-email-2023-03-31) includes the header in `headers`. For example, an automated notice from an agency-approved sender would have this header.

```text
X-Protective-Marking: VER=2025.1, NS=gov.au, SEC=OFFICIAL:Sensitive, ORIGIN=notices@example.gov.au
```

The configured sender supplies ORIGIN. Both body alternatives show the display label at the start and end. The subject is unchanged. Confirm the agency accepts this origin, namespace and subject handling. This implementation has no per-message caveats or extra instructions. Where required controls or additional markings cannot be provided, keep that mail path disabled. The setting covers mail sent by Keyring. Azure Action Groups and other external senders need separate configuration.

## Evidence and rollback

Record the image revision, configuration approval, tested destinations, consumer results and exceptions. Restrict tests to synthetic data. The Rust tests exercise the mock mail submission and output formats. The [browser report](accessibility.md) describes local checks and open human testing. No live gateway or physical printer is covered.

If an authorised rollback is needed, drain again and restore the previous approved parameter file and matching consumer settings. Recheck every output before reopening. Removing the setting cannot recall, reclassify or repair files, printed copies or messages already released. Handle incorrectly marked copies through the agency incident process.

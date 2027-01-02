<p align="center">
  <img src="docs/images/keyring-banner.png" alt="Keyring: Self-hosted console for Azure Key Vault" width="100%">
</p>

# Keyring

[![OpenSSF Scorecard](https://api.scorecard.dev/projects/github.com/jusso-dev/keyring/badge)](https://scorecard.dev/viewer/?uri=github.com/jusso-dev/keyring)

Keyring is a self-hosted console for teams that manage secrets, certificates and keys in Azure Key Vault. Sign in with Entra ID. Keyring calls your vaults as you, and Azure checks your permissions. You can request activation of an eligible role through Privileged Identity Management (PIM) or email the vault owners to request access.

Azure Key Vault stores the items and their tags. Keyring has no separate database for vault contents. The Keyring server writes no secret values to disk. Protect host swap, crash dumps and any files people download separately. It holds sessions, tokens, pending imports and certificate uploads in memory. Your browser can keep pinned and recent item names and paths. Keyring can send its audit events to Log Analytics for use with Microsoft Sentinel and email notifications through Azure Communication Services.

Keyring is written in Rust (Axum and Askama) and ships as a single Docker image. There's no Node.js or npm anywhere in the build.

> **Status.** Release `v1.0.0`. Every automated test in this repository runs against mock Entra ID, Resource Graph, ARM, Key Vault, Log Analytics, audit ingestion and email endpoints. The Key Vault REST calls have been run against real vaults, by hand and with an opt-in test. Real-tenant runs between 17-11-2026 and 29-12-2026 confirmed browser sign-in, MFA claims challenges, secrets, keys, certificates, expiry, age, health, search, audit, sign-out, audit sink ingestion to `KeyringAudit_CL`, ACS email delivery (expiry, watched reads, deletes, bulk changes, access requests and shares) and the Event Grid expiry webhook; all findings from those runs ([#250](https://github.com/jusso-dev/keyring/issues/250), [#251](https://github.com/jusso-dev/keyring/issues/251), [#291](https://github.com/jusso-dev/keyring/pull/291), [#295](https://github.com/jusso-dev/keyring/pull/295)) are fixed. Still to confirm on a real tenant: PIM (the test tenant had no PIM licence), Conditional Access step-up, the Sentinel content, private vaults and a screen-reader pass. [docs/real-vault-checklist.md](docs/real-vault-checklist.md) lists each check and what has been confirmed. Work is tracked in [issues](https://github.com/jusso-dev/keyring/issues).

[![Watch Keyring in 52 seconds. Home shows the vault inventory and upcoming expiries.](docs/film/overview.jpg)](https://films.middler.io/keyring-overview)

[Watch the 52-second overview](https://films.middler.io/keyring-overview). Start on Home, search across vaults, spot a secret missing from production and see how to set it there alone. Then check what expires next and who changed a secret. [Demo details and music credit](docs/film/README.md).

## What it does

Each line links to where it is described in full.

### Find and use secrets

- **Sign in with Entra ID** (OpenID Connect) and **find your vaults** across every subscription you can see, with Azure Resource Graph ([How access works](#how-access-works), [Vault discovery](docs/architecture.md#vault-discovery)).
- **Secrets**: list, reveal and copy (Keyring hides the value again after 30 seconds and tries to clear the clipboard), create, edit, set a new value, view versions and roll back, enable or disable, set expiry and tags, delete and recover ([Secrets](docs/architecture.md#secrets)).
- **Types**: a plain Password, or a Login, Database, API key or SSH private key with one field each, stored as JSON in the one secret and copied field by field ([Secrets](docs/architecture.md#secrets)).
- **Certificates**: list, upload `.pfx` or `.pem`, download `.cer` or `.pfx`, create with a policy, self-signed or from an issuer already on the vault, and change what happens near expiry ([Certificates](docs/architecture.md#certificates), [Certificate issuers](#certificate-issuers)).
- **Keys**: list, create, rotate, enable or disable, and set a rotation policy. The Keys pages expose only public key material ([Keys](docs/architecture.md#keys)).
- **Search** for a secret, certificate or key across every vault you can see, by name, tag, description, owner or content type. Values are never read ([Search](docs/architecture.md#search)).
- **Notes and tags**: a description on any item, tag rows with suggestions from the vault's own tags, and tags that link to the list filtered by them ([Well-known tags](#well-known-tags)).
- **Owners**: who looks after each item and each vault, kept in tags, with **Owned by me** on the lists ([Owners](#owners)).
- **Pinned and recently opened** items on the home page, kept in your browser only ([Pinned and recently opened](docs/architecture.md#pinned-and-recently-opened)).
- **Generator** for passwords, GUIDs and API keys ([Password policy](#password-policy)).

### Control

These are Keyring controls. Key Vault doesn't know about them, and the Azure CLI and portal aren't limited by them. A Conditional Access policy on Key Vault itself is what applies everywhere.

- **Step-up**: ask for a Conditional Access authentication context, or a recent sign-in, before a reveal, private key download, rollback, copy to another vault, purge, share, role activation or loosened reveal limit ([Step-up](docs/deploy.md#step-up-before-sensitive-actions)).
- **Reasons**: ask for a reason, and a ticket reference if you like, before a value is shown or before every change. It goes on the audit event ([Reasons](docs/deploy.md#a-reason-before-a-value-is-shown)).
- **Password policy** for values people type or import ([Password policy](#password-policy)).
- **Owner rule**: refuse to save an item without an owner ([Owners](#owners)).
- **No reveal while the audit sink fails**, with `KEYRING_AUDIT_REQUIRED` ([Audit sink](docs/deploy.md#audit-sink)).
- **Typed names** before a delete, and purge off unless an admin turns it on ([Threat model](docs/architecture.md#threats-and-what-stops-them)).
- **PIM**: when Key Vault refuses you and you're eligible for the role it needs, turn it on from that page. PIM applies its approval rules. Sharing a secret is a separate role assignment using the sharer's Azure permissions. **My access** lists your roles on a vault, with time left ([PIM activation](docs/architecture.md#pim-activation), [Give people access](#5-give-people-access-to-vaults)).
- **Request access**: where PIM isn't available, the same page offers **Request access**, which emails the vault's owners with your reason. Sending the email changes no permissions. The owners decide whether to grant access ([Access requests](docs/deploy.md#access-requests)).
- **Reveal limits**: a `keyring-reveal` tag of `copy-only` (copy without showing) or `none` (no reveal, copy or private key download in Keyring) on a sensitive secret or certificate ([Reveal limits](#reveal-limits)).
- **Share a secret** (off by default, `KEYRING_SHARING`): give a person or security group Key Vault Secrets User on one secret until a date, as a real Azure role assignment made as you. Without PIM, Azure doesn't end it on the date ([Sharing a secret](#sharing-a-secret)).
- **Permission hints**: buttons your roles don't allow stay visible but disabled, with the role to ask for. Only a hint: Key Vault still decides ([Permission hints](docs/architecture.md#permission-hints)).

### Audit and compliance

- **Key Vault's audit log**, read as you, per vault and per item, in plain words ([Audit](docs/architecture.md#audit)).
- **Reports across vaults**: secret values read, private keys downloaded, deletes and purges, refused requests, and one person's activity, with CSV export ([Across vaults](docs/architecture.md#across-vaults)).
- **Used by in the last 30 days**: the people, apps and managed identities that read or used an item, shown before you change it. It's advice: an empty list is never shown as proof that a change is safe ([Used by](docs/architecture.md#used-by-in-the-last-30-days)).
- **Keyring's own audit events** for every action, refusals included, in its log and optionally in a Log Analytics table ([Logs](docs/deploy.md#logs), [Audit sink](docs/deploy.md#audit-sink), [Keyring activity](docs/deploy.md#keyring-activity)).
- **Microsoft Sentinel content** for that table: a parser, analytic rules (all off until you turn them on), hunting queries and a workbook ([docs/sentinel.md](docs/sentinel.md)).
- **Access**: who can reach a vault and each item in it, from Azure role assignments (PIM eligible ones included) or access policies, with CSV export ([Access](docs/architecture.md#access)).
- **Executive reports**: how every vault you can see is set up and when its items expire, as a page to print, a CSV and JSON, with a client's or your own name on it ([Walkthrough 19](docs/guides/19-executive-reports.md)).
- **Access review**: one row per item with its owner, description, expiry, when its value last changed, who used it in the last 90 days, who has access and its rotation status, as a page and a CSV to keep each quarter ([Access review](docs/architecture.md#access-review)).

### Lifecycle

- **Expiry dashboard** across vaults, grouped by how soon, with CSV export ([Expiry dashboard](docs/architecture.md#expiry-dashboard)).
- **Age view**: every item by how long since its value last changed, with a "Not changed in over a year" badge ([Age view](docs/architecture.md#age-view)).
- **Rotation status** of secrets, read from tags your rotation job writes. Keyring doesn't rotate secrets itself ([docs/rotation.md](docs/rotation.md)).
- **Change many at once**: tags, description, owner, notify list, enabled and (for secrets and keys) expiry on up to 100 ticked items, after a page that shows each change ([Secrets](docs/architecture.md#secrets)).
- **Import** many secrets from a `.env` or CSV file, after a preview of names, never values. There is no export ([Secrets](docs/architecture.md#secrets)).
- **Copy a secret to another vault** without showing its value ([Secrets](docs/architecture.md#secrets)).
- **Collaborate across environments**: compare secrets side by side across `dev`, `test`, `staging` and `prod` vaults without reading values, spot missing or drifting items, export parity CSVs, and set separate values per environment with built-in duplicate-value protection ([Walkthrough 17](docs/guides/17-environments.md)).

### Notifications

- **Expiry emails**: Key Vault's near-expiry and expired events, delivered by Event Grid to an Azure Monitor action group, or to Keyring, which emails them through Azure Communication Services ([docs/alerts.md](docs/alerts.md#expiry-emails-from-keyring)).
- **Activity emails**: a watched item read (to its `notify` addresses, and optionally its owner), a delete, purge or bulk change, and a PIM role turned on or off (to the vault's owners). Never a value or a reason ([Activity emails](docs/deploy.md#activity-emails)).
- **Access request and share emails**: a request to the vault's owners, and a note to the person a secret is shared with ([Email](docs/deploy.md#email)).
- **Health emails** to the admins: the audit sink failing and recovering, a burst of refused requests, and Keyring's own client secret near expiry ([Health notices](docs/deploy.md#health-notices)).
- **Access alerts** run by Azure Monitor: a watched secret read, a purge, or one caller refused again and again ([Access alerts](docs/alerts.md#access-alerts)).

### Operations

- **Health**: `/healthz`, `/healthz/audit` and `/healthz/notify` for probes, and **vault health** for each vault's audit logs, RBAC, soft delete, purge protection, network access, owners, items without expiry or rotation, items expiring soon, items not cycled in a while, and Defender for Key Vault ([Vault health](docs/architecture.md#vault-health)).
- **Defender alerts**: Microsoft Defender for Key Vault's plan on each subscription and its alerts on your vaults, with a CSV, on Home, vault health and the executive report ([Defender for Key Vault](docs/architecture.md#defender-for-key-vault)).
- **Deploy** to App Service, Container Apps or hardened Azure VMs (Trusted Launch or Confidential VM) with the Bicep templates in `infra/` (including the Key Vault Guardrails Azure Policy initiative in `infra/policy/`) or the modular Terraform stacks in `infra/terraform/`, with vault access for the managed identity scoped to Keyring's config vault ([docs/deploy.md](docs/deploy.md), [infra/vm/README.md](infra/vm/README.md), [infra/terraform/README.md](infra/terraform/README.md)).
- **Private networks**: reach vaults that only accept private traffic ([docs/private-vaults.md](docs/private-vaults.md)).

## What covers what

Keyring is a console over Key Vault, not a second vault. This table says, for each thing people expect of a secrets tool, whether Key Vault does it, Keyring does it, other Azure services do it, or nobody here does.

| Capability | Covered by | How |
| --- | --- | --- |
| Storing secrets, certificates and keys, with versions, soft delete and encryption | Key Vault | Keyring reads and writes vault contents as the signed-in person, without a separate vault database |
| Who may read or change what | Key Vault | Entra RBAC or access policies on the vault. Keyring shows who has access and which role a button needs |
| Role activation and sharing | Azure | PIM decides activation requests. Email requests grant no access. With sharing enabled, Keyring can assign Key Vault Secrets User on one secret as the sharer. A plain assignment stays in effect until someone removes it |
| Reveal controls | Keyring | Hidden until asked for, hidden again after 30 seconds, an attempt to clear the clipboard, optional step-up and reasons, per-item reveal limits. Keyring controls only: the CLI and portal aren't limited |
| Password rules and an owner on every item | Keyring | `KEYRING_PASSWORD_POLICY` and `KEYRING_REQUIRE_OWNER`. Keyring rules only, as above |
| Audit trail | Key Vault and Keyring | Enable Key Vault diagnostic logging for vault operations. Keyring can send application events, including reasons where supplied, to a configured audit destination |
| SIEM | Keyring | Sentinel content for Keyring's audit table, run by Sentinel in your workspace |
| Access review and reports | Keyring | A per-vault access review (owner, last change, who used it in 90 days, who has access, rotation status per item) and reports across vaults, as pages and CSV |
| Sharing one secret for a set time | Keyring and Azure (PIM) | Off by default. A Key Vault Secrets User assignment on the one secret, made as the sharer. With PIM, Azure ends it on the date; without PIM, it stays until someone revokes it. No one-time links |
| Expiry warnings | Azure (Key Vault, Event Grid) and Keyring | Key Vault raises the events and Event Grid delivers them. Keyring shows the dashboard and can send the emails |
| Rotating keys and renewing certificates | Key Vault | Key Vault's rotation policy and certificate renewal. Keyring sets both |
| Rotating a secret on the system it belongs to | Not covered | Keyring shows what your rotation job's tags say. See [docs/rotation.md](docs/rotation.md) for Azure's own pattern |
| Finding vaults and items | Keyring | Vaults through Resource Graph, items by search across vaults |
| Finding credentials outside Key Vault (on servers, in code, in accounts) | Not covered | |
| Session recording | Not covered | |
| Apps and pipelines reading secrets | Key Vault | Managed identities, Key Vault references, the CSI driver and CI tasks. See [Apps and pipelines](#apps-and-pipelines) |
| A credential API of Keyring's own | Not covered | On purpose. See [Apps and pipelines](#apps-and-pipelines) |
| A browser extension or form filling | Not covered | |
| App registration secrets and certificates | Not covered | Entra's own tools. See [docs/app-credentials.md](docs/app-credentials.md) |

## Apps and pipelines

Keyring is for people. Apps, services and pipelines should read Key Vault directly, with their own identity, using what Azure already provides:

- **Managed identities.** Give the app a managed identity and a Key Vault role on the secrets it needs. No credential to store or rotate ([managed identities](https://learn.microsoft.com/entra/identity/managed-identities-azure-resources/overview)).
- **Key Vault references.** App Service, Functions and Container Apps can read a setting straight from Key Vault, as the app's identity ([App Service](https://learn.microsoft.com/azure/app-service/app-service-key-vault-references), [Container Apps](https://learn.microsoft.com/azure/container-apps/manage-secrets)).
- **The Secrets Store CSI driver** mounts secrets into pods on AKS ([CSI driver](https://learn.microsoft.com/azure/aks/csi-secrets-store-driver)).
- **CI tasks.** Azure Pipelines has a Key Vault task, and GitHub Actions can sign in to Azure with OpenID Connect, with no stored secret, then read Key Vault ([Azure Pipelines](https://learn.microsoft.com/azure/devops/pipelines/tasks/reference/azure-key-vault-v2), [GitHub Actions](https://learn.microsoft.com/azure/developer/github/connect-from-azure-openid-connect)).

**Why Keyring adds no API of its own.** Key Vault's REST API already is that API, with RBAC, throttling and its own audit log. A Keyring API would need either an identity of its own with access to vaults, or tokens that outlive a person's session. Keyring has neither, on purpose: every call it makes to a vault is made as the signed-in person. Apps that call Key Vault as themselves also show up by name in its audit log, which is what **Used by** and the access review read.

## Documentation

- [Documentation site](https://jusso-dev.github.io/keyring/): these docs as a website.
- [Enterprise comparison and migration guide](docs/comparison/01-enterprise-comparison.md): comparing Keyring + Azure Key Vault against Delinea Secret Server, CyberArk, HashiCorp Vault, 1Password/Bitwarden, Infisical/Doppler and the Azure portal, with a five-phase migration playbook.
- [Security architecture and controls](docs/security/01-security.md): trust boundaries, controls C1 to C29 with source and test proofs, STRIDE threat summary and ISM / Essential Eight / NIST SP 800-53 mapping.
- [Threat model](docs/threat-model.md): trust boundaries, a diagram of where each threat is stopped, and all 39 STRIDE threats with what is left.
- [Design document](docs/design-overview.md): the formal solution design overview and chapter sources in `docs/design/`.
- [Deployment guide](docs/deploy.md): step-by-step Azure deployment, hardening, monitoring and upgrades.
- [Walkthrough guides](docs/guides/00-about.md): each page, step by step, for people using Keyring.
- [Administrator SOPs](docs/admin/admin-sops.md): procedures for the people who run Keyring.
- [Developer guide](docs/admin/developer-guide.md): repository layout, checks, invariants, local end-to-end demo and PDF/Word documentation builds.
- [docs/architecture.md](docs/architecture.md): engineering reference.

## Screenshots

These show the current Keyring app running against the mock Azure services from the test suite. Every vault, name and value is made up. The web interface serves Geist and Inter locally, with system fallbacks. The overview and walkthrough films show the earlier layout.

### Home

Start from the home page, then open a vault or move straight to secrets, certificates, keys and reports.

<img src="docs/images/screenshots/home.png" alt="Home, with bars for how soon things expire, a line on Defender alerts, a security posture score with how many vaults meet each control, a table of the vaults to check first, and a menu of every page" width="800">

### Secrets

The secrets in a vault. Each one has a status badge (Active, Expired, Expires within 30 days, Disabled, Not active yet or Managed by a certificate) with a label and a shape, so colour isn't the only signal. Values aren't read to draw this list.

<img src="docs/images/screenshots/secrets-list.png" alt="Secrets list for kv-payments-prod showing ten secrets in a table with Active, Expired, Expires within 30 days, Disabled, Not active yet and Managed by a certificate badges, owners, when each value changed, and expiry dates or No expiry" width="800">

A secret's details. The value stays hidden until you choose Show value.

<img src="docs/images/screenshots/secret-detail.png" alt="Details of the secret db-connection-string: an Expires within 30 days badge, buttons to set a new value and edit its details, tabs for versions, who used it and access, a hidden value panel, the current version's dates and tags, and the same secret in the dev and test vaults" width="800">

The value after Show value. Keyring hides it again after 30 seconds and tries to clear the clipboard. A note says the read is recorded.

<img src="docs/images/screenshots/secret-reveal.png" alt="The value of db-connection-string in a bordered monospace box with Copy, Show for longer and Hide, a Hiding in 30 seconds countdown, and a note that the read is recorded" width="800">

<details>
<summary>Creating a secret, with a mistake caught</summary>

The form keeps non-secret fields and says what to fix, next to the field and in a summary at the top. The secret value must be entered again.

<img src="docs/images/screenshots/secret-form-error.png" alt="The Create a secret form with an error summary at the top and a message under Expires saying the expiry date has already passed" width="800">
</details>

<details>
<summary>Deleted secrets</summary>

Deleted secrets can be recovered until Key Vault removes them for good on the date shown.

<img src="docs/images/screenshots/deleted.png" alt="Deleted secrets in kv-payments-prod: two secrets with the date each was deleted, the date it will be permanently deleted and a Recover button" width="800">
</details>

### Certificates and keys

Certificates in a vault, with who owns each one and when it expires.

<img src="docs/images/screenshots/certificates-list.png" alt="Certificates list for kv-payments-prod: internal-gateway marked Expires within 30 days and payments-api-tls marked Active, with owners and expiry dates" width="800">

A certificate's subject, other names, issuer, dates and policy, with downloads for the public part and, when the policy allows it, the private key.

<img src="docs/images/screenshots/certificate-detail.png" alt="Details of the self-signed certificate payments-api-tls: Upload a new version and download buttons, subject and other names, validity dates, thumbprint, the policy saying it renews automatically 30 days before it expires, and its versions" width="800">

<details>
<summary>Changing what happens near expiry</summary>

Choose whether Key Vault renews the certificate or emails the vault's contacts, and how many days ahead. Key Vault won't remove an action once one is set, so "Do nothing" is only offered before then.

<img src="docs/images/screenshots/certificate-renewal.png" alt="Renewal settings for internal-gateway with options to renew automatically or email the vault's certificate contacts, Do nothing greyed out because Key Vault won't remove an action once set, and a days before expiry box set to 30" width="800">
</details>

The Keys list marks keys managed by certificates. The Keys pages only show public key material. The Keys client has no export, backup, release, decrypt, unwrap or sign call. The [`no_route_can_reach_private_key_operations` test](tests/integration/keys.rs) checks the client source for those operation paths. An authorised user can download an exportable private key from the certificate's backing secret through **Certificates**.

<img src="docs/images/screenshots/keys-list.png" alt="Keys list for kv-payments-prod showing five keys, two marked Managed by a certificate and one marked Expires within 30 days, with owners and expiry dates" width="800">

<details>
<summary>A key and its rotation policy</summary>

A key's type, what it's allowed to do and its dates, with Rotate now and the rotation policy one click away.

<img src="docs/images/screenshots/key-detail.png" alt="Details of the RSA 2048 key payments-signing, allowed to sign and verify, with its public key and buttons to rotate now, edit details and change the rotation policy" width="800">

The rotation policy: when Key Vault makes a new version, when each version expires and when to raise a near-expiry event.

<img src="docs/images/screenshots/key-rotation.png" alt="Rotation policy form for payments-signing set to rotate 335 days after each version is made, expire each version after 365 days and send a near-expiry event 30 days before" width="800">
</details>

### Across vaults

Everything that expires, across every vault you can see, grouped by how soon. A row of counts links to each group's table. Only names and dates are read.

Beside it, **By time since the value changed** (`/expiry/age`) groups the same items by when their current version was made, oldest first, so a secret with no expiry that hasn't changed in three years still shows up. Secrets and keys that belong to a certificate change with it, so only the certificate is listed.

<img src="docs/images/screenshots/expiry.png" alt="Expiry page with a count tile for each of expired, next 7 days, 8 to 30 days, 31 to 90 days, more than 90 days and no expiry set, then a table per group of secrets, certificates and keys from every vault" width="800">

<img src="docs/images/screenshots/credential-age.png" alt="Expiry page by time since the value changed, with a count for each group, then secrets, keys and certificates grouped by how long since their value changed" width="800">

Vault health lists configuration warnings and unavailable checks across the vaults you can see.

<img src="docs/images/screenshots/vault-health.png" alt="Vault health with a table of checks for each vault, then what to do about each check and the vaults it is for" width="800">

Who read or changed what in a vault, from its diagnostic logs, in plain words.

<img src="docs/images/screenshots/audit.png" alt="Audit page for kv-payments-prod listing recent events with time, person, action such as Viewed secret value or Rotated key, item name, result (Allowed, or one Refused request) and IP address" width="800">

<details>
<summary>Vaults, sign-in and a phone-sized screen</summary>

The vaults you can see across subscriptions, with how each one is set up.

<img src="docs/images/screenshots/vaults.png" alt="Vaults page listing five vaults, kv-payments-prod marked Current, with environment, subscription, owners, soft delete, purge protection, audit logs and an Open button" width="800">

The sign-in page.

<img src="docs/images/screenshots/sign-in.png" alt="Sign in to Keyring page explaining that Keyring acts as you and shows the idle and maximum session limits, with a Sign in with Microsoft button" width="800">

The secrets list on a phone. The navigation moves to the top and the table scrolls sideways.

<img src="docs/images/screenshots/mobile-secrets.png" alt="The secrets list on a 390 pixel wide screen, with the vault and person in the top bar, the navigation across the top and the filters stacked" width="300">
</details>

To take these again, start the demo in one terminal and run the script in another with the cookie line the demo prints:

```sh
cargo test --test screenshots -- --ignored --nocapture
KEYRING_DEMO_COOKIE=keyring_session=... scripts/screenshots.sh
```

The demo is in `tests/screenshots.rs` and needs no Azure. The script uses a pinned Playwright through `npx` and writes to `docs/images/screenshots/`.

## Password policy

With `KEYRING_PASSWORD_POLICY` set, a value a person types or pastes into a **Password** secret, or the **Password** field of a **Login**, must meet it when they create the secret or set a new value, and so must each value imported from a file or typed into **Set across environments**. The form says what the policy asks for before anyone types, and a value that falls short gets an error on that field naming the rule it missed. The check runs on the server, in memory, when the form is sent; the browser only gets a `minlength` hint. Keyring never logs the value, its length or which rule it failed beyond the audit event's reason code `password_policy`.

An import row that misses it is skipped and named in the preview, and the rest is imported. Import never makes a typed secret: a row with one of Keyring's own content types is refused, policy or not. Every plain secret counts as a Password, so a PEM block or connection string in a plain secret is checked too; choose the type that fits (SSH key, API key, Database) or use the Azure CLI. It doesn't apply to Database, API key and SSH key secrets (machine credentials, keys and passphrases), to secrets copied from another vault (a value Keyring already holds, with its type), or to a rollback (an old value restored as it was). Values from Keyring's generator are checked like any other; its defaults (24 characters, all four classes) meet a policy such as `min=14,upper,lower,digit,symbol,max-repeat=3,common` nearly every time, and if one doesn't, the form says why and Generate makes another. It is a Keyring control, like step-up: Key Vault doesn't know about it, and the Azure CLI and portal aren't limited by it. Details in [deploy.md](docs/deploy.md#password-policy).

## Well-known tags

Keyring writes notes, owners and item policies to the item's Key Vault tags. They show in the portal and the CLI like any tag, and each counts towards Key Vault's 15 tags per item.

| Tag | On | Meaning |
| --- | --- | --- |
| `description` | secret, certificate, key | A note on what the item is for: up to 256 characters, line breaks allowed. Set with the Description field. Anyone who can see the item's tags can read it, so don't put secrets or personal details in it |
| `owner` | secret, certificate, key | One email address: the person (their UPN) or team who looks after the item. Set with the Owner field |
| `notify` | secret, certificate, key | Up to 5 more email addresses to tell about the item, separated by commas, within the tag's 256 characters. Set with the Notify field |
| `keyring-owners` | vault (an Azure resource tag, not a Key Vault tag) | The vault's owners: email addresses separated by commas. Keyring reads it from Resource Graph and never changes it. Set it in the vault's **Tags** blade in the Azure portal, or with `az tag update --resource-id <vault ID> --operation merge --tags keyring-owners=ops@example.com` |
| `rotation`, `rotation-last`, `rotation-status` | secret | What the last rotation did, written by your rotation job and read by Keyring ([docs/rotation.md](docs/rotation.md)) |
| `keyring-reveal` | secret, certificate | A reveal limit: `copy-only` or `none`. Set with the Reveal limit control on a secret's forms or a certificate's Edit details. See [Reveal limits](#reveal-limits) |

Addresses in these tags are personal data that anyone who can read the item's tags (or the vault's) can already see. Keyring shows them, a plain address as a `mailto:` link, but never logs them, puts them in an audit event or a flash message, or builds one of its own URLs (a query string, redirect, filter suggestion or pager link) with an address in it. Each must be one plain address, such as `alex@example.com`, and in `KEYRING_NOTIFY_ALLOWED_DOMAINS` when that is set. A value set in the portal or the CLI that isn't is shown as it is, with a note, and kept unless you change that field.

### Reveal limits

A `keyring-reveal` tag on a sensitive secret or certificate limits what Keyring does with its value:

| Value | Secret | Certificate |
| --- | --- | --- |
| `copy-only` | No Show value: **Copy value** puts it on your clipboard without showing it on screen, and Keyring tries to clear the clipboard after 30 seconds (a browser can refuse: in a background tab, and in Firefox and Safari until you click on the page). It keeps the value off a screen someone else can see (over a shoulder, a shared or recorded screen); it doesn't stop the signed-in person, who can paste it. Copy to another vault still works, and the copy keeps the limit | The private key can't be downloaded (a file has no clipboard to clear), the same as `none` |
| `none` | Keyring refuses to show it, copy it, or copy it to another vault, and says to use the app's own identity or the Azure CLI | The private key can't be downloaded. The public certificate can |
| anything else, or the name in another case | Treated as `none`, shown as it is with a note, and kept until someone changes it. An unknown value never means "no limit" | Same |

What it is and isn't:

- **A Keyring control, like step-up.** Key Vault doesn't know about it. The Azure CLI, the portal and the SDKs aren't limited by it, and anyone who can change the item's tags can change it there.
- **`copy-only` keeps the value off the screen, not out of the browser.** To copy, the value has to reach your browser. It is in the page as a hidden form field, never shown, selectable or read out by a screen reader, and the page says so.
- **Every check is on the server**, on each path that could show or carry the value: reveal of any version (the current version's limit or the asked-for version's, whichever is stricter), copy to another vault, private key download, rollback, Set a new value, Edit details, import and the bulk change. A limit is checked before the value is read, and again on what Key Vault sends back, so a tag added in between still stops it. It is checked before step-up or a reason is asked for.
- **Nothing in Keyring drops it by accident.** Rollback, Set a new value, import over an existing secret, certificate upload over an existing certificate and copy to another vault (whatever is ticked) all carry the stricter limit onto the new version. Tag rows, the bulk change and import files refuse the tag name.
- **Loosening it is gated and audited.** Through Keyring, the limit is changed only with its own control. Loosening it (`none` to `copy-only` or no limit, `copy-only` to no limit) needs the same step-up and reason as a reveal; strengthening it needs nothing extra. The audit event says it changed, from what to what (`reveal_limit_from`, `reveal_limit_to`: `unset`, `copy-only`, `none` or `other`). A refusal is an audit event with `reason_code` `reveal_limited`, and isn't a read.
- Keys have no value to show, so the control isn't on keys.

### Owners

**Owned by me** on the secrets, certificates and keys lists shows the items whose `owner`, or one of whose `notify` addresses, is the address you signed in with, ignoring case. It is a tick box in the filter form, so it works without JavaScript and with the other filters and paging, and the link it makes says only `mine=1`: never your address.

The lists' tag filter, the expiry and age pages' tag filter, the search box and the filter-as-you-type box find `owner` and `notify` like any tag: `owner`, `owner=ops@example.com`, or `notify=sam@example.com` for an item whose notify list holds that address. The filter boxes never suggest them, and the tags on an item's page never link to them, so Keyring never builds a link with an address in it. If you type one into a filter, it goes in the page's address, which your browser keeps in its history; Keyring never logs query strings, but a proxy in front of it may. **Owned by me** filters by your own address without that.

With `KEYRING_REQUIRE_OWNER=true`, Keyring refuses to save an item without an `owner`:

| Where | What happens |
| --- | --- |
| Create a secret, certificate or key; upload a certificate | Refused with an error on the Owner field. An upload onto a certificate that has an owner keeps it |
| Edit details and Set a new value on a secret; Edit details on a certificate or key | Refused with an error on the Owner field when the owner is empty, including an item that never had one. An owner set elsewhere that isn't a plain address counts, and is kept |
| Import from a file | A row without an `owner` column value is skipped and named in the preview, and gets its own `owner_required` event, unless the secret it goes onto has an owner, which it keeps. A `.env` file has no owner column, so with the policy on, import new secrets from a CSV |
| Set across environments | Refused with an error on the Owner field when it is empty and a chosen vault's secret has no owner to keep |
| Copy to another vault | Refused unless the source has an owner and Tags is ticked, so the copy brings it |
| Change many at once | **Remove the owner** isn't offered and is refused; the other changes don't touch the owner |
| Rotate a key, roll back a secret, enable, disable, renew a certificate | Not checked: they keep the item's tags as they are, and no form shows the owner |

Like the password policy, it is a Keyring rule: Key Vault doesn't know about it, and the Azure CLI and portal aren't limited by it. The emails that use these tags (access requests and activity) check `KEYRING_NOTIFY_ALLOWED_DOMAINS` again when they send.

## Sharing a secret

Off by default. With `KEYRING_SHARING=true`, a secret's page has **Share**: pick a person or security group by name and an end date (at most `KEYRING_SHARE_MAX_DAYS`, default 30), and Keyring gives them **Key Vault Secrets User** on that one secret. Plainly:

- **A share is a real Azure role assignment, made as you**, with your own token. Only someone Azure already lets assign roles on the secret (Owner or User Access Administrator, or Key Vault Data Access Administrator where there is no PIM) can share. Keyring's managed identity takes no part, and Keyring keeps no list of shares: the **Shared with** section, **My shares** and **Revoke** read Azure each time.
- **With PIM** (Entra ID P2), the share is a PIM assignment with an end date, and Azure removes it at the end of that day.
- **Without PIM licensing**, it is a plain role assignment, and **Azure doesn't remove it on the end date**. Keyring marks it **Overdue** on the secret's page and in the access review, with Revoke, but doesn't remove it itself.
- **A PIM setting that refuses the request refuses the share.** Keyring doesn't fall back to a plain assignment, which would have no end date and step round the setting.
- **No one-time links.** A share gives access through Key Vault's RBAC, and the person reads the secret as themselves, in Keyring, the portal or the CLI.
- Refused before anything changes in Azure: a certificate's backing secret, a secret with a `keyring-reveal` tag, a share with yourself, and vaults that use access policies. Sharing asks for step-up and a reason as a reveal does, when those are set up.
- With `shares` in `KEYRING_NOTIFY_TYPES`, the person shared with and the sharer get an email, never with the value.

It needs two delegated Microsoft Graph permissions, `User.ReadBasic.All` and `GroupMember.Read.All` (step 4), only when sharing is on. Details in [deploy.md](docs/deploy.md#sharing-a-secret).

## How access works

```
Browser ──OIDC──> Keyring ──on-behalf-of──> Entra ID ──token──> Key Vault / ARM / Resource Graph
```

1. You sign in with Entra ID. Keyring gets an access token for its own API.
2. Keyring swaps that token for Key Vault and Azure Resource Manager tokens using the [on-behalf-of flow](https://learn.microsoft.com/entra/identity-platform/v2-oauth2-on-behalf-of-flow).
3. Keyring calls your vaults as you. Its managed identity has separate permissions for infrastructure, including the dedicated config vault.

Exactly who makes each call:

- **As you (on-behalf-of):** everything that reads or changes Key Vault, Resource Graph, ARM or Log Analytics data on your behalf. With sharing on, also Microsoft Graph, to find people and groups by name, and the share's role assignment itself.
- **As Keyring's managed identity:** proving to Entra that it is the Keyring app, in place of a client secret (the federated credential, [step 2](#2-choose-how-keyring-proves-it-is-this-app)), writing rows to the audit sink (Keyring's own audit events, sent to a Log Analytics table, [docs/deploy.md](docs/deploy.md#audit-sink)), sending email through Azure Communication Services ([Email](docs/deploy.md#email)), and, when configured, holding write claims in one storage container ([Concurrent writes](docs/deploy.md#concurrent-writes)). The platform can also use this identity to read configuration and pull an image.
- **The identity's roles:** reading Keyring's own config secrets, Monitoring Metrics Publisher on the one audit data collection rule, and, with email on, a custom role holding only `Microsoft.Communication/CommunicationServices/Read` and `/Write` on the one Communication Services resource in Keyring's own resource group. Azure has no narrower permission that can send: Write also lets the identity change that resource's settings, but it can't read or regenerate its keys. With `KEYRING_WRITE_LOCK_ACCOUNT` set, Storage Blob Data Contributor on the `keyring-write-locks` container. With a private Azure Container Registry, AcrPull on it, which you give. Check that the identity has no direct or inherited access to user vaults or workspace data.

That's why Keyring uses OIDC and not SAML. A SAML assertion can't be exchanged for a downstream token.

See [docs/architecture.md](docs/architecture.md) for more.

## Threat model

Keyring uses delegated tokens for people's vault operations and separate [managed identity grants](docs/design/07-identity-and-access.md#managed-identity-grants) for infrastructure. Choose private ingress or a public endpoint restricted to trusted IP ranges. Verify the effective network rules, DNS and any proxy in front of the app after deployment. The diagram shows the trust boundaries and which identity makes each call.

![Keyring threat model. People and attackers on the left, Keyring in the middle, the Microsoft cloud on the right, with trust boundaries between them. Red T-numbers mark where each threat is stopped.](docs/images/threat-model.svg)

The threats reviewers ask about first:

| ID | Threat | What stops it | What is left |
| --- | --- | --- | --- |
| T1 | Keyring used to reach vaults a person can't | User vault operations use the person's delegated token. Check the service identity for direct and inherited access to user vaults | An unintended grant can give the service identity separate access |
| T2 | Stolen session cookie | Random 256-bit ID in an http-only `__Host-` cookie, configurable idle and maximum lifetimes, server-side lock and sign-out, optional step-up | Works until the session ends. Set `KEYRING_STEP_UP_MAX_AGE` |
| T3 | Managed identity used with nobody signed in | The app registration is delegated-only, and on-behalf-of needs a person's token | Holds only while no application permission is added |
| T5 | Cross-site request forgery | Vault-bound form token and an Origin check on every mutating route, tested | The Event Grid webhook is exempt and checks an Entra token instead (T10) |
| T6 | Made-up audit rows | The identity can only append to one rule; it can't read, change or delete rows | Check a row that matters against Key Vault's own log |
| T12 | Values or tokens in logs | Redacting, zeroised wrappers; tests capture every log line at TRACE and look for them | Copies inside upstream crates aren't zeroised |
| T14 | Cross-site scripting | Escaped templates, `default-src 'none'` CSP, no inline code, no `innerHTML` | None known |
| T18 | Accidental or malicious deletes | Typed-name confirmation on the server, purge off by default, no bulk delete | The CLI and portal can still delete |
| T23 | Supply chain or container tampering | Pinned toolchain, crates, actions and image digests, `cargo deny` and `cargo audit`, distroless non-root image, [verify provenance for the exact release artefact](SECURITY.md#verifying-an-image) | Trust in crates and base images that pass the checks |
| T28 | A value read around Keyring's controls | Reveal limits, step-up and the reason gate in Keyring | Keyring's own controls: the CLI and portal aren't limited. Use Conditional Access on Key Vault |
| T39 | Unrestricted internet access | The templates stop deployment if the required access setting is missing or an IPv4 range is wider than /16. Verify the combined rules and each proxy | A proxy or overly broad allow-list can expose Keyring |

All 39 threats, with STRIDE categories, assets and trust boundaries, are in [docs/threat-model.md](docs/threat-model.md). The controls behind them, with source files and tests, are in [Security architecture and controls](docs/security/01-security.md). To report a problem, see [SECURITY.md](SECURITY.md).

## Entra app registration

Keyring needs one app registration in your tenant. It acts as both the app people sign in to and the API whose token Keyring swaps for Key Vault and Azure tokens. You'll need to be able to create app registrations, and an admin to grant consent.

### 1. Register the app

1. In the [Entra admin centre](https://entra.microsoft.com), go to **Entra ID > App registrations > New registration**.
2. **Name**: anything, for example `Keyring`.
3. **Supported account types**: *Single tenant only*, the one with your tenant's name.
4. **Redirect URI**: platform **Web**, value `http://localhost:3000/auth/callback` for local use.
5. Select **Register**. From the overview page, note the **Application (client) ID** and **Directory (tenant) ID**.
6. Go to **Authentication** and add a second **Web** redirect URI, `http://localhost:3000/auth/signed-out`. Sign-out sends people to Entra, and Entra only sends them back to an address registered here.

For a real deployment, add `https://<your-host>/auth/callback` and `https://<your-host>/auth/signed-out` as well.

### 2. Choose how Keyring proves it is this app

Keyring sends this proof to Entra when you sign in, when it refreshes your token and for the on-behalf-of exchange. Pick one option. With both set, the client secret signs Keyring in and the identity is only for the audit sink, email and shared write claims.

#### Option A: client secret (local use)

1. Go to **Certificates & secrets > Client secrets > New client secret**.
2. Pick an expiry and select **Add**.
3. Copy the **Value** (not the Secret ID) straight away. It's only shown once.

Set it as `ENTRA_CLIENT_SECRET`. Keep it in your host's secret store or a Key Vault, never in this repo.

Client secrets expire (after two years at most, often sooner by policy). When one runs out, nobody can sign in and Entra reports AADSTS7000222. Note the expiry date, and see [Rotating secrets](docs/deploy.md#rotating-secrets) for replacing it without downtime.

#### Option B: managed identity (Azure deployments, nothing to rotate)

On App Service, Container Apps or an Azure VM, the app registration can trust the user-assigned managed identity that Keyring runs as. Keyring then sends a short-lived token from that identity instead of a secret. There is no secret to store, rotate or leak.

1. Deploy Keyring with a user-assigned managed identity. The Bicep templates in `infra/` already create one (`<name>-id`). Note its **client ID** and its **principal (object) ID**:

   ```sh
   az identity show -g <rg> -n <name>-id --query "{clientId:clientId, principalId:principalId}"
   ```

2. Save this as `credential.json`. Use your tenant ID, and the identity's principal ID as the `subject`:

   ```json
   {
     "name": "keyring-managed-identity",
     "issuer": "https://login.microsoftonline.com/<tenant ID>/v2.0",
     "subject": "<identity principal (object) ID>",
     "description": "Trust Keyring's managed identity as this app",
     "audiences": ["api://AzureADTokenExchange"]
   }
   ```

3. Add it to the app registration:

   ```sh
   az ad app federated-credential create --id <app client ID> --parameters credential.json
   ```

4. Set `KEYRING_MANAGED_IDENTITY_CLIENT_ID` to the identity's client ID, and leave `ENTRA_CLIENT_SECRET` unset. With the Bicep templates, set `useFederatedCredential` to `true`. On App Service and Container Apps, Keyring uses `IDENTITY_ENDPOINT` and `IDENTITY_HEADER`, which the platform sets itself once a managed identity is assigned. On an Azure VM, set `KEYRING_MANAGED_IDENTITY_MODE=imds` instead (the VM templates set this).

Entra accepts a wrong issuer, subject or audience when you create the credential and only fails later, at sign-in. If sign-in fails after this, check those three values first. The audience above is for the global Entra cloud.

**What this changes:** the managed identity can now act as the Keyring app registration. Federation alone gives it no access to user vaults. The registration holds only delegated permissions, and the on-behalf-of exchange needs a signed-in person's token, so the identity cannot reach any vault. That stays true only while the app registration has **no application permissions**. Don't add any, or the identity could use them with nobody signed in.

Certificate credentials (a `client_assertion` signed with a certificate) aren't supported yet.

### 3. Expose an API

1. Go to **Expose an API**. Next to **Application ID URI** select **Add** and accept the default, `api://<client ID>`.
2. Select **Add a scope**:
   - **Scope name**: `access_as_user`
   - **Who can consent**: *Admins and users* (or *Admins only*)
   - Fill in the display names and descriptions, for example *Use Keyring as you*.
3. Save. If you use a different Application ID URI or scope name, set `ENTRA_API_SCOPE` to the full scope.
4. Only for `KEYRING_STEP_UP_MAX_AGE`: go to **Token configuration > Add optional claim**, choose **ID**, tick **auth_time** and select **Add**. Entra leaves the time of the sign-in out of the token unless the app asks for it, and Keyring then can't tell that a sign-in was recent.

### 4. Add API permissions

Go to **API permissions > Add a permission** and add these **delegated** permissions:

| API | Permission | Why |
| --- | --- | --- |
| Azure Key Vault | `user_impersonation` | Read and change secrets as you |
| Azure Service Management | `user_impersonation` | List vaults with Resource Graph as you |
| Log Analytics API | `Data.Read` | Read Key Vault's audit logs for the audit view, as you |
| Microsoft Graph | `openid`, `profile`, `offline_access` | Sign in, show your name, stay signed in |
| Microsoft Graph | `User.ReadBasic.All`, `GroupMember.Read.All` | Only with `KEYRING_SHARING=true`: find people and security groups by name when sharing a secret, as you. `GroupMember.Read.All` needs admin consent. Leave both out if sharing is off |

Log Analytics API is under **APIs my organization uses**; search for "Log Analytics".

Then select **Grant admin consent for <your tenant>**. Without it, sign-in or the first vault page will say your organisation needs to approve Keyring. If only the audit page says so, the Log Analytics API permission is missing or hasn't been consented to.

### 5. Give people access to vaults

Give people the Azure roles they need on their vaults. Keep the service identity's configuration and infrastructure permissions separate. Azure RBAC is recommended; vaults on access policies work too.

| To do this in Keyring | Role | Where |
| --- | --- | --- |
| See vaults in the vault list | Reader | Subscription, resource group or vault |
| List secrets and see their details, deleted ones too | Key Vault Secrets User (or Key Vault Reader for names and dates only) | Vault |
| Expiry dashboard, age view and search across vaults | Key Vault Reader on each vault (names and dates only), and Reader to see the vault | Vault |
| Show and copy a secret's value | Key Vault Secrets User | Vault |
| Add secrets, set new values, edit details, enable or disable | Key Vault Secrets Officer | Vault |
| Roll back to an older version | Key Vault Secrets Officer | Vault |
| Copy to another vault | Key Vault Secrets User on the source, Key Vault Secrets Officer on the target | Both vaults |
| Delete and recover secrets | Key Vault Secrets Officer | Vault |
| Permanently delete secrets (only if `KEYRING_ALLOW_PURGE=true`) | Key Vault Secrets Officer | Vault |
| List and view certificates, download `.cer` | Key Vault Reader | Vault |
| Download a certificate with its private key | Key Vault Certificate User (this can also read secret values, see below) | Vault, or just that certificate |
| Upload, create, enable or disable, delete and recover certificates | Key Vault Certificates Officer | Vault |
| List the vault's certificate issuers (to offer them when creating a certificate) | Key Vault Certificates Officer (without it, only self-signed is offered) | Vault |
| List and view keys, copy public keys | Key Vault Reader (or Key Vault Crypto User) | Vault |
| Create, rotate, enable or disable, edit rotation policy, delete and recover keys | Key Vault Crypto Officer | Vault |
| See where a vault sends its logs (audit view, vault list, vault health) | Reader | Vault or resource group |
| Vault health: settings checks | Reader | Vault or resource group |
| Vault health: secret expiry, certificate renewal and key rotation counts | Key Vault Reader | Vault |
| Defender alerts, and the Defender for Key Vault check | Security Reader (or Reader) | Subscription |
| Read audit events | Log Analytics Reader | The workspace the vault's diagnostic setting uses |
| Turn on an eligible Key Vault role (PIM), see My access, turn it off | An eligible PIM assignment of that role (Entra ID P2 or Governance), and Reader on the vault: without it Keyring can't find the vault in Azure | Vault, above it, or one item in it |
| Audit reports across vaults | Reader and Log Analytics Reader, as above | Each vault, and each workspace they log to. Vaults and workspaces you can't read are listed, not hidden |

These roles apply to the whole vault unless you assign them on a single item. **Key Vault Certificate User and Key Vault Secrets User can both read secret values.** Certificate User needs to, because a certificate's private key is kept in its backing secret, but at vault scope it can read every secret in the vault. Where that matters, assign it on the one certificate (its scope is `<vault ID>/certificates/<name>`, or `<vault ID>/secrets/<name>` for the backing secret) instead of the vault.

For access-policy vaults, the matching permissions are: secrets Get and List for reading, plus Set, Delete, Recover and Purge to change them; certificates Get and List, plus Create, Import, Update, Delete, Recover and Purge (and List Issuers); keys Get and List, plus Create, Rotate, Update, Delete, Recover and Purge (and Get rotation policy, Set rotation policy).

Role changes can take a few minutes to apply.

**PIM.** If your organisation uses Privileged Identity Management for Azure resources and you're eligible for the role a "You don't have access" page names, the page offers **Activate** beside "What to ask for". You pick how long (up to what PIM allows), give a reason and a ticket if PIM asks for them, and Keyring sends the request to PIM as you. PIM decides: it may turn the role on, wait for an approver, or ask you to sign in again with a stronger method. **My access** under each vault lists your Key Vault roles there, eligible and on, with time left and **Deactivate**. Keyring reads these roles and requests from Azure each time and needs no new permission. Without PIM, or without an eligible role, the 403 page is as it was.

**Request access.** Where PIM isn't available (it needs Entra ID P2) and email is on with `access-requests`, the same page offers **Request access** instead: pick this item or the whole vault, give a reason and an optional ticket, and Keyring emails the vault's owners (its `keyring-owners` tag, or Keyring's admins when it names nobody) and tries to send you a copy. The receipt confirms the requested role and scope. Check delivery and approval with the owner. Keyring keeps no request. With sharing on, a request for one secret's read role links the owner to **Share**, which gives just that with an end date. Without PIM, Azure doesn't end it by itself: the owner revokes it. For other requests, the email links to the vault's Access control page in the Azure portal or, for one item, to the vault's list of secrets, certificates or keys. One request per role and vault an hour. **My access** lists the same for each Key Vault role you don't have.

Buttons your roles don't allow stay visible but are disabled, with the role from this table beside them. Keyring reads your permissions from Azure for this and keeps them for five minutes, so a new role may take that long to show. Opening **My access** makes it ask again straight away. It's only a hint: Key Vault still decides, and if Keyring can't read your permissions, or the vault uses access policies, every button stays enabled.

## Configuration

Set these as environment variables. Don't commit them. Keyring checks every setting at start: a value it can't use stops it starting, rather than turning a check off. The Bicep templates set most of them from parameters (see [docs/deploy.md](docs/deploy.md#parameters)).

### Sign-in and identity

| Variable | Default | What it's for |
| --- | --- | --- |
| `ENTRA_TENANT_ID` | Required | Directory (tenant) ID, a GUID |
| `ENTRA_CLIENT_ID` | Required | Application (client) ID, a GUID |
| `ENTRA_CLIENT_SECRET` | Required unless the managed identity is set | The client secret value from step 2, option A |
| `ENTRA_API_SCOPE` | `api://<client ID>/access_as_user` | The scope Keyring asks for at sign-in (step 3) |
| `APP_BASE_URL` | Required | Public URL of this app, used for redirects and to check that form posts come from Keyring. Must be `https://` except for `http://localhost`. Scheme, host and port only: Keyring must be at the root of its host, not under a path like `/keyring` |
| `SESSION_SECRET` | Required | At least 32 random characters with at least 8 distinct characters, used to encrypt short-lived cookies. Generate one with `openssl rand -base64 48`. Keyring won't start if it's shorter, low-entropy, still the `replace-me` placeholder, or an unresolved Key Vault reference. See [Rotating secrets](docs/deploy.md#rotating-secrets) |
| `KEYRING_MANAGED_IDENTITY_CLIENT_ID` | Unset | The client ID (a GUID) of Keyring's one user-assigned managed identity, used for Keyring's own calls only: the federated credential (step 2, option B), the audit sink, email and shared write claims. Without `ENTRA_CLIENT_SECRET`, it replaces the secret. With it, the secret signs Keyring in to Entra and the identity is only for the others. Needs `IDENTITY_ENDPOINT` and `IDENTITY_HEADER`, which App Service and Container Apps set for you (or `KEYRING_MANAGED_IDENTITY_MODE=imds` on an Azure VM). Keyring won't start if they're missing, or if `IDENTITY_ENDPOINT` isn't a plain `http://` address on `localhost`, `127.0.0.1` or `169.254.0.0/16` |
| `KEYRING_WRITE_LOCK_ACCOUNT` | Unset | Azure Storage account for shared write claims. Required across overlapping Keyring writers. Grant the managed identity Storage Blob Data Contributor on the private `keyring-write-locks` container. |
| `KEYRING_MANAGED_IDENTITY_MODE` | `platform` | How Keyring calls the local managed identity token service: `platform` (default, for App Service and Container Apps using `IDENTITY_ENDPOINT` and `IDENTITY_HEADER`) or `imds` (for Azure VMs and VMSS using Azure IMDS at `http://169.254.169.254/metadata/identity/oauth2/token` with `Metadata: true`). Needs `KEYRING_MANAGED_IDENTITY_CLIENT_ID` |
| `KEYRING_FEDERATED_IDENTITY_CLIENT_ID` | Unset | Deprecated: the old name for `KEYRING_MANAGED_IDENTITY_CLIENT_ID`, still read for one release with a warning at start. Setting it with `ENTRA_CLIENT_SECRET` stops Keyring starting, as before. Setting both names to different identities stops Keyring starting |
| `KEYRING_CLIENT_SECRET_EXPIRES` | Unset | With `ENTRA_CLIENT_SECRET` only. The secret's expiry date, `YYYY-MM-DD`. With `health` on, the admins get email at 30, 14, 7 and 1 days before it, on the day, and once it has passed. Keyring won't start with a malformed date, or with this set and no client secret |

### Controls

Each of these is a Keyring control. Key Vault doesn't know about it, and the Azure CLI and portal aren't limited by it.

| Variable | Default | What it's for |
| --- | --- | --- |
| `KEYRING_PROTECTIVE_MARKING` | Empty (off) | Agency-approved label for pages, print, reports, CSV, JSON and email. Choose `UNOFFICIAL`, `OFFICIAL`, `OFFICIAL: Sensitive` or `PROTECTED` only where authorised. Check [handling and export changes](docs/assurance/markings.md) first. |
| `KEYRING_EMERGENCY_ACCOUNT_OID` | Unset (off) | Optional Entra ID object ID (GUID) of an agency break-glass account. When set, sign-in by that account records a `session.emergency_sign_in` audit event, shows a `Needs action.` banner to signed-in users and on `/status` for this process, and sends a `health` email to `KEYRING_NOTIFY_ADMINS` when health notices are enabled. Custody, rotation and testing remain with your organisation in Entra ID |
| `KEYRING_SESSION_IDLE_MINUTES` | `60` or the maximum, whichever is shorter | Whole minutes without user activity, 1 to 10080. New install examples set `15`. Must not exceed `KEYRING_SESSION_MAX_MINUTES` |
| `KEYRING_SESSION_MAX_MINUTES` | `720` | Whole minutes since sign-in, 1 to 10080. New install examples set `720`. Activity cannot extend this limit |
| `KEYRING_STEP_UP_AUTH_CONTEXT` | Unset | A Conditional Access authentication context ID, `c1` to `c99`. Before a reveal, private key download, rollback, copy to another vault, purge, sharing or revoking a share, turning on a PIM role, or loosening a reveal limit, Keyring checks the sign-in met it and, if not, asks Entra for it. See [Step-up](docs/deploy.md#step-up-before-sensitive-actions) |
| `KEYRING_STEP_UP_MAX_AGE` | Unset | Minutes, 1 to 720, since the person last signed in for those same actions to go ahead. Older, and Keyring asks for a fresh sign-in. For tenants without Conditional Access |
| `KEYRING_REQUIRE_REASON` | `off` | `off`, `reveal` or `all`. With `reveal`, Keyring asks for a reason (5 to 200 characters) before it shows, copies or shares a secret, downloads a private key or loosens a reveal limit; with `all`, before every change too. The reason goes on the audit event. See [Reasons](docs/deploy.md#a-reason-before-a-value-is-shown) |
| `KEYRING_REASON_TICKET_PATTERN` | Unset | A regular expression a ticket reference must match as a whole, such as `(INC\|CHG)[0-9]{7}`. Shape only: no ticket system is called. Needs `KEYRING_REQUIRE_REASON` |
| `KEYRING_PASSWORD_POLICY` | Unset (no policy) | Rules for a password typed into a Password secret or a Login's password field, on create and on Set a new value, for each value typed into Set across environments, and for each imported value, such as `min=14,upper,lower,digit,symbol,max-repeat=3,common`. Each part is off unless listed: `min=N` (fewest characters, 1 to 256), `upper`, `lower`, `digit`, `symbol`, `max-repeat=N` (most of one character in a row, 1 to 64) and `common` (not on Keyring's built-in list of common passwords). An unknown or repeated part, or a number out of range, stops Keyring starting. See [Password policy](#password-policy) |
| `KEYRING_REQUIRE_OWNER` | `false` | `true` to refuse creating or editing a secret, certificate or key without an `owner` tag, on every form that shows the Owner field, and to skip import rows that would leave a secret without one. See [Owners](#owners) |
| `KEYRING_ALLOW_PURGE` | `false` | `true` to allow permanent deletes |
| `KEYRING_SHARING` | `false` | `true` adds **Share** to a secret's page: a time-limited Key Vault Secrets User assignment on that one secret, made as the person sharing, for a person or security group picked by name. Needs the two Microsoft Graph permissions in step 4. See [Sharing a secret](#sharing-a-secret) |
| `KEYRING_SHARE_MAX_DAYS` | `30` | The longest a share can last, in days, 1 to 365 |

### Audit

| Variable | Default | What it's for |
| --- | --- | --- |
| `KEYRING_AUDIT_INGESTION_ENDPOINT` | Unset (no sink) | The audit sink: the data collection rule's logs ingestion endpoint, `https://<rule>.<region>.ingest.monitor.azure.com`. Set with `KEYRING_AUDIT_DCR_ID`, or neither. Needs `KEYRING_MANAGED_IDENTITY_CLIENT_ID`: the sink writes only as that identity. See [Audit sink](docs/deploy.md#audit-sink) |
| `KEYRING_AUDIT_DCR_ID` | Unset | The rule's immutable ID, `dcr-` and 32 hexadecimal digits |
| `KEYRING_AUDIT_STREAM` | `Custom-KeyringAudit_CL` | The rule's stream |
| `KEYRING_AUDIT_MINIMISE` | `false` | With a sink, omit names, personal IDs and free text from audit records. Disables per-vault Keyring activity. See [audit delivery](docs/deploy.md#audit-sink) and [example rows](docs/audit-samples.json). |
| `KEYRING_AUDIT_REQUIRED` | `false` | `true` to refuse reveals, private key downloads, copies to another vault, shares, revokes, reveal-limit loosening and permanent deletes while the audit sink is degraded (immediately if cold-start delivery fails before the first confirmation, or after failing for over a minute). Needs the audit sink |
| `KEYRING_AUDIT_WORKSPACE_ID` | Unset | The resource ID of the Log Analytics workspace that holds `KeyringAudit_CL`, `/subscriptions/<id>/resourceGroups/<group>/providers/Microsoft.OperationalInsights/workspaces/<name>`. Each vault's audit page then gains a **Keyring activity** view of that table, read as the signed-in person: they need Log Analytics Reader on the workspace. The templates set it from `auditWorkspaceId`. See [Keyring activity](docs/deploy.md#keyring-activity) |

### Email

All optional. Email is off unless `KEYRING_NOTIFY_ACS_ENDPOINT` is set, and every other `KEYRING_NOTIFY_*` setting is refused without it. See [Email](docs/deploy.md#email).

| Variable | Default | What it's for |
| --- | --- | --- |
| `KEYRING_NOTIFY_ACS_ENDPOINT` | Unset (no email) | The Communication Services resource's endpoint, `https://<resource>.<geography>.communication.azure.com`. Needs `KEYRING_MANAGED_IDENTITY_CLIENT_ID` and `KEYRING_NOTIFY_SENDER`: email is sent only as that identity |
| `KEYRING_NOTIFY_SENDER` | Required with the endpoint | The sender, `DoNotReply@<verified domain>`. One plain address |
| `KEYRING_NOTIFY_TYPES` | None | Notices to send, separated by commas. Accepted: `expiry`, `access-requests`, `watched-reads`, `destructive`, `role-use`, `health`, `shares`. See [Email](docs/deploy.md#email) for what each sends |
| `KEYRING_NOTIFY_ADMINS` | None | Up to 20 addresses, separated by commas, for health and fallback notices |
| `KEYRING_NOTIFY_ALLOWED_DOMAINS` | Any domain | Every recipient must be in one of these domains |
| `KEYRING_NOTIFY_RATE_PER_HOUR` | `20` | Emails an hour to one recipient for one type, 1 to 1000 |
| `KEYRING_NOTIFY_AUDIT_RECIPIENTS` | `false` | `true` to put recipients' addresses on audit events |
| `KEYRING_NOTIFY_OWNER_ON_READ` | `false` | `true` to send watched-read emails to the item's `owner` as well as its `notify` addresses. Set `KEYRING_NOTIFY_ALLOWED_DOMAINS` before turning `watched-reads` on. See [Activity emails](docs/deploy.md#activity-emails) |
| `KEYRING_NOTIFY_BURST_THRESHOLD` | `20` | With `health` on: more than this many refused or denied requests from one person or address in 15 minutes emails the admins, 1 to 1000. See [Health notices](docs/deploy.md#health-notices) |
| `KEYRING_EVENTGRID_AUDIENCE` | `api://<client ID>` | With `expiry` in `KEYRING_NOTIFY_TYPES` only. The `aud` Event Grid's token must have on `/hooks/eventgrid`. See [Expiry emails from Keyring](docs/alerts.md#expiry-emails-from-keyring) |
| `KEYRING_EVENTGRID_SUBSCRIPTIONS` | Unset (any subscription) | Recommended with `expiry` in `KEYRING_NOTIFY_TYPES`. Subscription IDs, separated by commas (at most 50), whose Key Vaults may send expiry events. An event from any other subscription refuses the delivery. See [Which subscriptions may send](docs/alerts.md#which-subscriptions-may-send) |

### Running

| Variable | Default | What it's for |
| --- | --- | --- |
| `KEYRING_LISTEN` | `0.0.0.0:3000` | Address to listen on |
| `KEYRING_LOG_LEVEL` | `info` | `error`, `warn`, `info` (default), `debug` or `trace`, in any case. Anything else, including `off` and filter strings such as `info,keyring=trace`, stops Keyring starting. Keyring's audit events are written at every level |
| `KEYRING_LOG_FORMAT` | `text` | `text` or `json`: one JSON object per line, with Keyring's audit events marked `"kind":"audit"`. See [Logs](docs/deploy.md#logs) |
| `KEYRING_TRUSTED_PROXY_HOPS` | `0` | How many proxies in front of Keyring add to `X-Forwarded-For`, so audit events record the browser's address, 0 to 8. `0` ignores the header. `1` on App Service and Container Apps (the templates set it). Too high a value lets a browser choose the address recorded. See [Client address](docs/deploy.md#client-address) |
| `KEYRING_STALE_AFTER_DAYS` | `365` | Days without a new value before a secret, certificate or key shows "Not changed in over a year" (or "over N days"). A whole number from 1 to 3650, default 365. Vault health's **Old values** check warns about these too |
| `KEYRING_EXPIRY_WARN_DAYS` | `30` | Days before expiry when an enabled secret, certificate or key becomes a warning: vault health's **Expiring soon** check, Home and the executive report. A whole number from 1 to 365, default 30 |

Seven more variables exist for the test suite only: `ENTRA_AUTHORITY_HOST`, `KEYRING_TEST_MANAGEMENT_URL`, `KEYRING_TEST_KEYVAULT_URL`, `KEYRING_TEST_LOGANALYTICS_URL`, `KEYRING_TEST_GRAPH_URL`, `KEYRING_TEST_AUDIT_INGESTION_URL` and `KEYRING_TEST_NOTIFY_ACS_URL`. They send people's tokens (and, for the authority host, the audit ingestion URL and the ACS URL, the client secret or the managed identity's token) to another server. Leave them unset. Keyring logs a warning at start naming any that are set.

### Sessions

A session ends when either limit is reached. Background refreshes do not reset the idle timer. With JavaScript on, the page warns you before idle expiry and offers to keep you signed in.

New install examples set a 15-minute idle limit and a maximum of 12 hours after sign-in. Keyring keeps no install history. Upgrading with both settings absent preserves the previous 60-minute idle limit and 720-minute maximum. While signed in, open `/status` to compare the effective limits with the recommended 15 and 720 minutes.

Choose **Lock** to end your local Keyring session and require a fresh sign-in. **Sign out** also asks Entra to sign you out.

Sessions live in memory, so restarting Keyring signs everyone out. A request that hits a bug (a panic) gets an error page; other people's sessions carry on. If you run more than one copy, use sticky sessions.

### Behind a proxy

- **Reverse proxy or load balancer in front.** Keyring ignores `X-Forwarded-*` headers, except that `KEYRING_TRUSTED_PROXY_HOPS` lets audit events take the browser's address from `X-Forwarded-For`. Set `APP_BASE_URL` to exactly the origin the browser uses (scheme, host and any port). If it differs, sign-in redirects go to the wrong place and form posts can be refused with "This request didn't come from Keyring".
- **Outbound proxy.** Calls to Entra ID and Azure honour `HTTPS_PROXY` and `NO_PROXY` (and their lower-case forms).
- **Private CA**, for example a firewall that inspects TLS. Keyring trusts the operating system's certificate store. The distroless image has only the public roots, so point `SSL_CERT_FILE` at a PEM file in the container that holds the public roots plus your CA. When `SSL_CERT_FILE` is set, only that file is used.

## Why Rust

Keyring handles secrets, so the less code we pull in from strangers, the better. A typical JavaScript web app installs hundreds of npm packages, any of which can run code at install time. Keyring keeps that list short and checked:

- **Rust, with few crates.** Axum on Tokio for the web server, Askama for HTML templates compiled into the binary, `reqwest` with rustls for calls to Azure, and sign-in (OpenID Connect with PKCE, RS256 ID token checks) written in Keyring on `ring`.
- **Server-rendered pages.** Pages are plain HTML and CSS. The only JavaScript is six small hand-written files (`app.js`, `behaviors.js`, `filter.js`, `pins.js`, `share.js`, `tags.js`) for extras like copy to clipboard, keyboard navigation, filtering a list as you type, pinned items, tag rows and the share picker. No npm, no bundler, no CDN scripts. The documentation site in `website/` uses Docusaurus and npm, but it is built separately, published to GitHub Pages and never shipped: the image and `Cargo.toml` never touch it (one Rust test reads its stylesheet, to check the colours).
- **Locked and checked.** `Cargo.lock` is committed, the toolchain is pinned in `rust-toolchain.toml`, and CI runs `cargo deny` (licences, advisories, banned crates, allowed sources) and `cargo audit` on every change.
- **Small image.** A multi-stage Docker build, the build frontend and base images pinned by digest, a static musl binary on a distroless base, running as non-root. It needs no writable filesystem: the `docker run` example and the VM make it read-only, but App Service and Container Apps have no setting for that.
- **Pinned automation.** GitHub Actions are pinned by commit SHA, and CI tools and the Bicep CLI by version. Dependabot proposes updates for crates, the Rust toolchain, Docker images and actions.

## Running it locally

1. Do the app registration above, with the `http://localhost:3000/auth/callback` and `http://localhost:3000/auth/signed-out` redirect URIs.
2. Copy the example settings and fill them in:

   ```sh
   cp .env.example .env
   ```

   Set `ENTRA_TENANT_ID`, `ENTRA_CLIENT_ID`, `ENTRA_CLIENT_SECRET` and `SESSION_SECRET`. Leave `APP_BASE_URL=http://localhost:3000`.

### With Rust

Install Rust with [rustup](https://rustup.rs). The right toolchain is picked up from `rust-toolchain.toml`. Keyring doesn't read `.env` itself, so load it into your shell first (single-quote values containing spaces or shell characters, such as `KEYRING_PROTECTIVE_MARKING='OFFICIAL: Sensitive'`):

```sh
(set -ae; . ./.env; exec cargo run)
```

### With Docker

`docker run --env-file` treats quotes as literal characters, so leave quotes out of `.env` when using Docker (for example, `KEYRING_PROTECTIVE_MARKING=OFFICIAL: Sensitive`).

```sh
docker build -t keyring .
docker run --rm -p 3000:3000 --env-file .env --read-only --cap-drop ALL --security-opt no-new-privileges keyring
```

The image is about 8 MB to download, 16 MB unpacked: a static binary on `gcr.io/distroless/static` with CA certificates and nothing else. It has no shell or package manager, runs as UID 65532, and needs no writable filesystem or Linux capabilities. Templates, CSS and JavaScript are compiled into the binary. `/healthz` answers `ok` without sign-in for health probes.

Then open http://localhost:3000 and sign in.

### Checks before a pull request

```sh
cargo fmt --check
cargo clippy --all-targets -- -D warnings
cargo test
cargo deny check
cargo audit
```

The tests run against mock Entra ID, Resource Graph, Key Vault and Log Analytics servers, so they need no Azure account. CI runs all of these plus the browser script, oracle, Bicep, Terraform, Sentinel and container checks, and `main` only takes changes through a pull request with CI passing.

### Which version am I running?

While signed in, open **About** (`/about`, linked from the top bar and **Status**) to see the package version, image version, source commit, process instance and active protective marking. Images built by CI also carry the commit in the `org.opencontainers.image.revision` label and the crate version in `org.opencontainers.image.version`. Pass the same build arguments when you build your own (see the top of `Dockerfile`), then check with:

```sh
docker inspect <image> --format '{{index .Config.Labels "org.opencontainers.image.revision"}}'
```

Changes are listed in [CHANGELOG.md](CHANGELOG.md).

## Common problems

| What you see | What to do |
| --- | --- |
| `Keyring can't start: missing environment variables` | The variables weren't loaded. With `cargo run`, run `(set -ae; . ./.env; exec cargo run)` so `.env` loads and fails fast on syntax or quoting errors |
| `SESSION_SECRET is not valid` | Use at least 32 random characters with at least 8 distinct characters, for example `openssl rand -base64 48`. Placeholders and repeated characters are refused |
| Entra says the redirect URI doesn't match (AADSTS50011) | Add exactly `APP_BASE_URL` + `/auth/callback` as a **Web** redirect URI. Check `http` vs `https`, the port and any trailing slash |
| Entra says the client secret is wrong (AADSTS7000215) | Use the secret's **Value**, not its Secret ID, and check it hasn't expired |
| Entra says the client secret has expired (AADSTS7000222) | Make a new one and update `ENTRA_CLIENT_SECRET`. See [Rotating secrets](docs/deploy.md#rotating-secrets) |
| After signing out you're left on Microsoft's "You signed out" page | Add `APP_BASE_URL` + `/auth/signed-out` as a **Web** redirect URI |
| "Your organisation needs to approve Keyring" | An admin needs to select **Grant admin consent** on the API permissions page |
| "Microsoft sign-in didn't finish" | Entra stopped the sign-in. Try again; if it keeps happening, check the app registration and redirect URI |
| "Microsoft sign-in didn't finish" with the code `invalid_scope` | Check step 3: the `access_as_user` scope exists, or `ENTRA_API_SCOPE` matches the scope you made |
| "Sign-in expired" right after signing in | The sign-in took more than 10 minutes, was started in another tab, cookies are blocked for the site, or you opened a different host (such as `127.0.0.1`) than `APP_BASE_URL` |
| Vault list is empty | Ask for Reader on the subscription or resource group. New role assignments can take a few minutes |
| "You don't have access" when opening secrets | Seeing a vault only needs Reader. Ask for the Key Vault role named on the page |
| "This vault is blocked from here" | The vault's firewall doesn't allow Keyring's address. Ask an admin to allow Keyring through it, or to set up a private endpoint |
| Everyone is signed out after a restart | Expected. Sessions are only kept in memory |

More, including other AADSTS codes, in [docs/troubleshooting.md](docs/troubleshooting.md).

## Certificate issuers

Keyring offers a short list of issuers when you create a certificate: **Self** (self-signed) and any issuer already set up on the vault, read from the vault's issuer list. Keyring refuses Key Vault's `Unknown` issuer (a request you have signed somewhere else, then merge back in), because it has no way to download the signing request or merge the signed certificate. Do those, and set up issuers, in the Azure portal or with the Azure CLI.

While a request waits for its issuer, the certificate's page shows it as pending and offers **Cancel this request**, which asks Key Vault to cancel it and then deletes it, so the name can be used again. The issuer may still issue it. A request that failed is cleared away with **Remove this request**.

## What Keyring doesn't support

- **Sovereign clouds.** Keyring works with the Azure public cloud only. The Entra ID, Resource Manager, Key Vault (`vault.azure.net`) and Log Analytics hosts are fixed in the code, so Azure Government and Azure China won't work.
- **Managed HSM** (`managedhsm.azure.net`). Only Key Vault vaults.
- **More than one tenant.** One Keyring serves one Entra tenant.
- **Hosting under a path.** Keyring must be at the root of its host.
- **Certificates signed outside Key Vault.** No `Unknown` issuer, signing request download or merge. See [Certificate issuers](#certificate-issuers).
- **Managing issuers.** Set them up in the Azure portal.
- **Rotating secrets on the system they belong to.** A new value set in Keyring changes Key Vault only. Use Azure's own pattern (Event Grid and a Function with its own identity), or better, remove the credential. See [docs/rotation.md](docs/rotation.md).
- **App registration secrets and certificates.** The expiry dashboard covers Key Vault only. See [docs/app-credentials.md](docs/app-credentials.md) for Entra's own tools.

## Deploying to Azure

Bicep templates for App Service, Container Apps and a VM are in `infra/`, and the same in Terraform in `infra/terraform/`, with optional private networking, expiry alerts and access alerts. See:

- [docs/deploy.md](docs/deploy.md): step-by-step deployment
- [docs/private-vaults.md](docs/private-vaults.md): reaching vaults that only accept private traffic
- [docs/alerts.md](docs/alerts.md): optional expiry emails with Event Grid, and emails when a watched secret is read, something is purged or a caller is refused again and again
- [docs/sentinel.md](docs/sentinel.md): optional Microsoft Sentinel content for Keyring's own audit table: an ASIM parser, analytic rules (all off until you turn them on), hunting queries and a workbook
- [docs/troubleshooting.md](docs/troubleshooting.md): common problems
- [docs/real-vault-checklist.md](docs/real-vault-checklist.md): what to check on the first run against a real tenant and vault

### Deploy Microsoft Sentinel content

Deploy Keyring's ASIM Audit Event parsers, analytic rules (all disabled by default), hunting queries and workbook into an existing Log Analytics workspace with Microsoft Sentinel enabled:

[![Deploy to Azure](https://aka.ms/deploytoazurebutton)](https://portal.azure.com/#create/Microsoft.Template/uri/https%3A%2F%2Fraw.githubusercontent.com%2Fjusso-dev%2Fkeyring%2Fmain%2Finfra%2Fsentinel%2Fazuredeploy.json)

The button deploys [infra/sentinel/azuredeploy.json](infra/sentinel/azuredeploy.json) (generated from [infra/sentinel/main.bicep](infra/sentinel/main.bicep)) and prompts for your existing workspace name and location. For Microsoft Sentinel Content Hub packaging (V3 `mainTemplate.json`, `createUiDefinition.json` and Azure-Sentinel YAML rule definitions), see [Solutions/Keyring/](Solutions/Keyring/README.md) and [docs/sentinel.md](docs/sentinel.md).

## Accessibility

Pages work with a keyboard and without JavaScript. Every form control has a label, each page has one main heading, errors are listed at the top with links to the fields and get focus, and colours meet WCAG AA contrast. Copy countdowns are announced at the start and near the end rather than every second. A test checks labels, headings and landmarks on every page.

If something doesn't work with your assistive technology, please open an issue.

## Prior art

Keyring learned from these projects. It doesn't copy their code.

- [akv-manager](https://www.npmjs.com/package/akv-manager)
- [TarasKovalenko/AzVault](https://github.com/TarasKovalenko/AzVault)
- [microsoft/AzureKeyVaultExplorer](https://github.com/microsoft/AzureKeyVaultExplorer)

## Licence

MIT. See [LICENSE](LICENSE).

NOTICE: `static/behaviors.js` follows the interaction behaviours of Vercel's UI SDK (https://github.com/vercel-labs/ui), Apache License 2.0. It is written again by hand; no UI SDK code is included.

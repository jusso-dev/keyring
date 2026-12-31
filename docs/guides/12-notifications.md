# Notifications people receive

This walkthrough explains the emails Keyring sends, who gets each one, and what an email never contains. Keyring sends email only when whoever runs it has turned email on and chosen which kinds to send.

## Who this is for

Anyone who might receive Keyring's emails: vault owners, item owners, people on a notify list, people who ask for access, and the Keyring admins.

| To do this | You need |
| --- | --- |
| Receive an email | Nothing in Azure. Whoever runs Keyring decides who gets each kind |

## Before you start

Nothing. Emails come from a `DoNotReply` address in your organisation's domain (or an Azure-managed one), with a subject starting `[Keyring]`, so mail rules can sort them. They set a mobile viewport so they fit a phone screen without shrinking.

## What an email never contains

A Keyring email holds a heading, a few lines, the item and vault where there is one, who and when, and a link to the item in Keyring. The copy of an access request that goes to the person who asked has no links. Each ends "Keyring never puts a secret value in an email.", or for watched reads, deletes, bulk changes and role use, "Keyring never puts a secret value, a reason or a justification in an email."

An email never holds a secret value, a token, a private key, Azure's error message, a description or a tag value. The reason a person typed appears only in an access request, and only when it can't become a link; activity emails only say a reason was given, and the others don't mention one. Opening the link signs you in to Keyring as usual, and you see only what your own roles allow.

## The emails

### Expiry

Subject: `[Keyring] Expiry:`, the kind, the name and the vault.

Sent when Key Vault says a secret, certificate or key is about to expire or has expired, and whoever runs Keyring has pointed that vault's events at Keyring. It says when the item expires, what to do to replace it (set a new value for a secret, upload a new version for a certificate, or rotate a key), its version, and has links to open it in Keyring and to the Expiry page. If the recipient doesn't hold the role to change it when they open the link, Keyring says which role to ask for and offers **Request access** when access requests are on.

Who gets it: the addresses whoever runs Keyring set for that vault's event subscription (only when Keyring limits email to allowed domains), otherwise the Keyring admins. Not the item's **Owner** or **Notify** tags: reading them needs vault access, which Keyring's own identity doesn't have.

Repeats: one email per item, version and event in 24 hours.

Long names wrap in the message and in lists of changed items. The name and link stay intact. If your mail app cuts off the message, switch to plain text. Check **Vault**, **Item**, **Version** and the UTC deadline before acting. **Open it in Keyring** opens the current item, which may have changed since the warning. Compare versions before replacing anything.

![Expiry notice with a long secret name wrapping on a phone.](../images/guides/12-expiry-phone.png)

### Health (to the admins only)

Subject: `[Keyring] Health`.

Sent to the Keyring admins only, when Keyring itself is in trouble:

| Email | When |
| --- | --- |
| **Keyring's audit sink is failing** | Keyring's own audit table hasn't accepted records for over five minutes |
| **Keyring's audit sink has recovered** | It is sending again |
| **Many refused requests in a short time** | One person or address was refused more than a set number of times in 15 minutes. Names them and the count, with a link to the person's activity. One for an address has no link, as nobody was signed in: Keyring's own log has those |
| **Keyring's client secret expires soon** | 30, 14, 7 and 1 days before Keyring's own client secret expires, and on the day |
| **Keyring's client secret has expired** | Once the date has passed. Nobody can sign in until it is replaced |

### Access requests

Subject: `[Keyring] Access request`.

Sent when someone selects **Send request** on the **Request access** page (walkthrough 10). Heading: "Someone asked for access to a vault".

Who gets it: the addresses in the vault's `keyring-owners` tag, read as the person asking. When the tag names nobody, or can't be read as that person, the Keyring admins, and the email says which: a tag that couldn't be read may name an owner to ask first. Keyring tries to send the requester a separate copy when their sign-in name is an eligible address outside the recipient list, headed "Your access request was sent", with no links, so it never shows who the owners or admins are.

What it holds: **Asked by** (their sign-in name), **Role**, **Vault**, **Scope** (one item, or "The whole vault"; for Key Vault Certificate User on a certificate, it notes that the private key lives in the secret of the same name so the role may be needed there too), **Reason**, **Ticket** if given, and **When**, with a link to the Azure portal (the vault's secrets, certificates or keys for one item, or its Access control page for the whole vault) and one to see who has access in Keyring. When sharing is on (`KEYRING_SHARING=true`) and the request is for **Key Vault Secrets User** on one secret, the owner's email links first to **Share** that secret in Keyring (`Share this secret in Keyring`, ahead of the Azure portal and Access links).

The reason and ticket are quoted only when they hold nothing a mail client could turn into a link: no `@`, no full stop with a letter or digit straight after it (so `example.com`, and even `v1.2`, are held back), no colon followed by anything but a space, no two slashes in a row, and no seven digits together as in a phone number (a date is fine, and a ticket may be a long number). If your Keyring has no ticket pattern, a ticket is quoted only when it is up to 32 letters, digits, `-`, `_`, `#` or `/`. Otherwise the field says it was "Given, but not shown here because it holds something a mail client could turn into a link", and points to the `access.request` event in Keyring's audit log.

What to do: Keyring keeps no request. When sharing is on and the request is for **Key Vault Secrets User** on one secret, you can use the **Share** link to grant that role on that secret alone with an end date (without PIM, Azure doesn't end it on that date: Keyring marks it **Overdue** and somebody has to revoke it by hand; see [16 Share a secret](16-share-secret.md)), or grant the role in the Azure portal on that secret's own Access control (IAM) page. For any other role or scope, Keyring can't grant access itself: if the request is right, grant the role in the Azure portal (for one item, open that item and use its own Access control (IAM) page, because a role given on the vault's page reaches everything in the vault). If the request isn't right, there is nothing to do. The requester's copy says whether an owner may share the secret from Keyring or grant the role in Azure.

Repeats: one request per person, vault and role an hour, and at most 10 live requests for one person.

### Watched item reads

Subject: `[Keyring] Watched item read:`, the kind, the name and the vault.

Sent when someone reveals a secret's value, downloads a certificate's private key, copies a secret to another vault, or rolls a secret back, and the item lists addresses to tell. Heading: "A watched item was read".

Who gets it: the addresses in the item's **Notify** field (its `notify` tag), from the current version. With `KEYRING_NOTIFY_OWNER_ON_READ=true`, its **Owner** too. An item with neither sends nothing.

What it holds: **Who**, **What**, **When**, **Vault** and **Item**, and a link to the item's activity in Keyring. **From address** (where the reader came from) is shown only when whoever runs Keyring has limited email to allowed domains. If a reason was given, **Reason** says it was given and is on the event in Keyring's audit log.

Repeats: at most 4 emails an hour about one item. The fourth says "This is the last email about reads of this item for up to an hour." Later reads in that hour are in Keyring's audit log only.

### Deletes, permanent deletes and bulk changes

Subject: `[Keyring] Delete or bulk change`, and for a single item, the kind, the name and the vault.

Sent when a secret, certificate or key is deleted or permanently deleted, or a bulk change goes through. Heading: "An item was deleted", or "Several items were changed at once" for a bulk change, which lists up to 50 changed names and counts the rest. One bulk change is one email, even if only some items changed.

Who gets it: the vault's owners from its `keyring-owners` tag, or the Keyring admins when it names nobody or can't be read.

### Role use

Subject: `[Keyring] Role use`.

Sent when someone turns a PIM role on or off through Keyring. A role that needs approval sends nothing, neither when it is asked for nor when it is approved: the approval happens in Azure, where Keyring doesn't see it. Set up PIM's own alerts for those roles. Heading: "A PIM role was turned on" or "A PIM role was turned off", with **Role**, **Scope** and, when turned on, **For** (how long). A justification is only said to have been given.

Who gets it: the vault's owners, or the admins, as for deletes. A role turned on above the vault (on its resource group or subscription) reaches more than this vault, so it goes to the admins as well.

### Shares

Subject: `[Keyring] Secret shared: secret <name> in <vault>`.

Sent when a secret is shared with a person through Keyring, with sharing and `shares` turned on. The person gets "A secret was shared with you", with who shared it, until when, and a link to the secret. Whoever shared it gets "You shared a secret". A group gets none. Nor does a share that PIM has to approve, even once it is approved, as Keyring doesn't see that: tell the person yourself.

### Who isn't told

For watched reads, deletes, bulk changes and role use, the person who acted isn't emailed about it, unless they are the only address. A refused or failed action sends nothing. One that Azure gave no clear answer to does, for a delete, a bulk change or a role: "An item may have been deleted", "Several items may have been changed at once" or "A PIM role may have been turned on". A delete or a role has **Result** "Not known", and a bulk change has **May have changed** with a count, and marks each name.

Confirmed on a real tenant on 18-11-2026: the access request, watched read, delete, bulk change and share emails. Not yet confirmed: the role use and health emails. See the "Access requests" section and the "Activity email:" rows in the "Deployment" section of [real-vault-checklist.md](../real-vault-checklist.md).

## What Keyring checks

- Every recipient must be in your organisation's allowed email domains, when Keyring is set to limit them.
- Each recipient gets at most a set number of emails an hour for each kind (20 unless set otherwise). The last one says "This may be the last of these emails you get for up to an hour". The first one held back is a `notify.failed` event with `reason_code` `recipient_rate_limited`.
- Security-critical notices (`health`, `destructive` and `role-use`) take priority over routine notices (`expiry`, `access-requests`, `watched-reads` and `shares`): they are sent first (with at most 8 priority alerts in a row before a waiting routine notice — preferring `expiry` and `access-requests` in FIFO order — gets a turn, so a burst of critical alerts cannot starve expiry warnings or access requests), keep their own rate-limit table, and evict the oldest `watched-reads` or `shares` notice first, then the oldest `expiry` notice (which Event Grid retries for up to 24 hours), and `access-requests` only last rather than being dropped if the queue fills. If the queue is already full when someone submits an access request, Keyring tells them it couldn't send right now (HTTP 503) and lets them try again rather than locking them out for an hour. Every dropped email is logged as a warning, counted under `dropped_queue_full` on `/healthz/notify`, and written as a `notify.failed` audit event with `reason_code` `queue_full`.
- Addresses are never logged or put in an audit event unless whoever runs Keyring turns that on.

## What is recorded

Each email writes one Keyring audit event: `notify.sent` or `notify.failed`, with the kind of email and how many recipients. A watched read that isn't emailed because the item's hourly limit is reached is still recorded on its own event (such as `secret.reveal`). Each delivery from Event Grid writes `notify.webhook`.

## Troubleshooting

| Problem | What to do |
| --- | --- |
| You expected an expiry email and got none | Ask whoever runs Keyring whether that vault's events go to Keyring, and who is on the list |
| An email has a link that asks you to sign in | That is expected. Keyring checks who you are before it shows anything |
| An email asks for a value or a password | It isn't from Keyring. Keyring never asks for one by email. Report it |
| A watched-read email for a read you didn't expect | Open the item's activity from the link and check who read it. If it wasn't expected, tell the vault's owners |
| Watched-read emails stopped | After 4 in an hour for one item, Keyring stops for up to an hour. The reads are still in the audit log |
| An access request shows "Given, but not shown here" | The reason held something like a web address. Read it on the `access.request` event in Keyring's audit log |
| Emails dropped when the queue was full | Check `/healthz/notify` (`dropped_queue_full`) and Keyring's audit log (`notify.failed` with `queue_full`). Event Grid retries evicted expiry warnings for up to 24 hours; check the Expiry page if an outage lasted longer |

## Related walkthroughs

- [10 Access](10-access.md)
- [08 Expiry dashboard, age view and expiry emails](08-expiry.md)
- [03 Tags, notes and owners](03-tags-notes-owners.md)

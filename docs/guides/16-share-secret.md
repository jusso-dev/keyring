# Share a secret

This walkthrough shows how to give a colleague or a security group read access to one secret until a date you pick, how to see who it is shared with, how to revoke a share, and how to read **My shares**. Sharing is off unless whoever runs Keyring turns it on.

A share is a real Azure role assignment: Keyring gives the person or group the Key Vault Secrets User role on that one secret, as you, with your own access. They can then read its value in Keyring, the portal or the Azure CLI. Nothing else in the vault is shared, and Keyring keeps no list of shares: every page reads them from Azure.

## Who this is for

| To do this | Azure role | Where |
| --- | --- | --- |
| Share a secret, and revoke a share | Owner or User Access Administrator. Where your organisation has no PIM, Key Vault Data Access Administrator (which can be limited to assigning Key Vault Secrets User) is enough | The secret or its vault |
| See the secret and who it is shared with | Key Vault Secrets User or Officer, and Reader to read the role assignments | The vault |
| Read a secret shared with you | Nothing more: the share gives you Key Vault Secrets User on that secret | The secret |

Key Vault Secrets Officer alone can't share: Azure decides who can create a role assignment, not Keyring.

## Before you start

- Check your Keyring has sharing on: the secret's page has a **Share** button. Disabled, with "Needs a role that can give roles, such as Owner" beside it, sharing is on but your roles don't allow it.
- Know who to share with: their name, email address or object ID, or a security group's name.
- Pick the last day they need it. Keyring allows up to a set number of days (30 unless whoever runs Keyring set `KEYRING_SHARE_MAX_DAYS` otherwise).
- Know whether your tenant has Privileged Identity Management (PIM, with Entra ID P2). It decides whether the access ends by itself.

## When the access ends

| Your tenant | What Keyring makes | At the end date |
| --- | --- | --- |
| Has PIM | A PIM assignment with that end date | Azure removes the access at the end of that day. **Shared with** says "(Azure removes it)" |
| Has no PIM licence | A plain role assignment, described as made by Keyring with its end date | Azure does NOT remove it. **Shared with** says "(Azure won't remove it)", and shows **Overdue** after the date until someone selects **Revoke** |
| Has PIM, but a PIM setting refuses the request (multifactor sign-in, a shorter time, a ticket) | Nothing. The share is refused and the page names the setting | Not applicable. Keyring doesn't fall back to a plain role assignment, since that would have no end date and step round the setting |

Without PIM, a share lasts until someone revokes it. Put a reminder in your calendar for the end date, and check **Shared with** or the access review (walkthrough 14) for **Overdue**.

## Steps

### Share a secret

1. Open the secret and select **Share**.

   If your Keyring asks you to confirm it's you, you see **Confirm it's you**, sign in again, and come back to the form.

   The page says Keyring gives the person or group "the Key Vault Secrets User role on this one secret until the date you pick". It does that as you.

2. In **Share with**, type part of a name and pick the person or security group from the list. Or type their exact email address or object ID.

   People and security groups are separate searches. If one fails, matches from the other can still appear. Each list can show up to ten entries. Narrow the name if the picker reaches that limit. If it reports unreadable results, check the recipient in your directory before sharing.

   The list comes from your directory through Microsoft Graph, as you, so it shows only who you could find yourself. If the list says groups can't be searched, people are still listed; ask whoever runs Keyring about the `GroupMember.Read.All` permission.

3. Pick **Until**: the last day they can read it, up to the most days your Keyring allows. It starts at 7 days from today.

4. Give a reason, and a ticket if asked. Your Keyring may ask for one, as it does before a value is shown. Don't type secrets or personal details.

5. Select **Share**.

   You are back on the secret's page with one of:

   - "Shared" the secret "with" them "until" the date. "Azure removes this access at the end of that day, in UTC."
   - "Asked to share" the secret: "PIM needs someone to approve it first." Nobody has access until it is approved.
   - "Shared" with them, and "PIM isn't licensed in this tenant, so Keyring made a plain role assignment. Azure won't remove this access on the end date. Keyring will show it as overdue."

   When your Keyring sends share emails, the person gets one naming the secret, the vault, the end date and you, with a link to the secret's page, and you get a receipt. A group gets none. Nor does a share that PIM has to approve, even once it is approved, as Keyring doesn't see that: tell the person yourself.

Not yet confirmed on a real tenant: every sharing step but the recipient's email. See the "Sharing a secret" section of [real-vault-checklist.md](../real-vault-checklist.md).

### See who a secret is shared with

6. Open the secret and read **Shared with**, under **Used by**.

   It lists everyone with a role on this secret on its own, with **Who**, **Role** and **Shared**. Shares made in Keyring say who shared them and until when, with **Overdue** once a plain share's date has passed. Roles given some other way say "Not through Keyring". Access to the whole vault is listed under **Access**, not here.

### Revoke a share

7. Under **Shared with**, select **Revoke** beside the share. Only shares Keyring made on this one secret have **Revoke**.

8. On **Revoke this share?**, type the secret's name, give a reason if asked, and select **Revoke**. If you see **Confirm it's you** first, sign in again: you come back to this page.

   Keyring says "Revoked the share of" the secret. "Azure can take a few minutes to apply it."

   Shared by mistake a moment ago? PIM doesn't end access in its first five minutes, and Keyring says "Not revoked yet". The person can still read the secret until you revoke it again a few minutes later, so if they mustn't, disable the secret, and any older version that is still enabled with the Azure portal or CLI. A share is of every version, and **Disable** turns off only the current one.

### Read My shares

9. Select **My access**, then **My shares**. This page needs Reader on the vault. With only a share, use the link in the email you got, or open the vault by its name and then the secret by its name.

   **Shared with me** lists secrets in this vault shared with you or with a group you are in, who shared each ("Not known" for a share made through PIM) and until when. **Shared by me** lists the ones you shared through Keyring, with **Overdue** where a plain share's date has passed. To revoke one, open the secret and use **Revoke** under **Shared with**.

## What Keyring checks

Keyring refuses these before anything changes in Azure:

| Check | What you see |
| --- | --- |
| The secret has a `keyring-reveal` tag on any version (walkthrough 13) | No **Share** button when any version has the tag, and **Shared with** says why. For an older version, take the tag off it with the Azure CLI, or make a new secret. A share tried anyway says "This secret has a reveal limit": Keyring won't give anyone else access to read it |
| The vault uses access policies | No **Share** button. A share tried anyway says "This vault can't share one secret": access policies can only give access to every secret in the vault |
| The secret belongs to a certificate | "This secret belongs to a certificate", with a link to open the certificate |
| You picked yourself | "That's you. You can't share a secret with yourself. Nothing was shared." |
| The end date is in the past | "The end date is in the past. Dates are in UTC", what day it is there now, and "Pick that day or a later one." |
| The end date is too far away | "A share can last at most" the most days your Keyring allows. "Pick an earlier end date." |
| Nobody matches what you typed | "Keyring couldn't find a person or security group with that in your directory. Check it and try again." Only people and security groups in your tenant can be picked |
| Too many searches | "Too many searches. Wait a minute and try again." |

Azure then decides:

| Azure says | What you see |
| --- | --- |
| You can't create role assignments here | "Not shared", naming the roles that can: Owner or User Access Administrator, or Key Vault Data Access Administrator where there is no PIM |
| They already have the role on this secret | "Already shared". To change the end date of a share made in Keyring, revoke it and make it again. A role given outside Keyring has to be removed in Azure first. Azure can take a few minutes to finish a revoke |
| A PIM setting refuses it | "Not shared", naming the setting, such as "PIM won't allow this role for that long". When it wants multifactor authentication, **Sign in again** asks for it. Nothing else is tried |
| PIM refuses the request | "PIM refused the request", and nothing was shared |

## What is recorded

`share.grant` when you share, with the secret, who it was shared with (object ID and type) and whether it went through PIM or as a plain assignment, and your reason. A refusal is `share.grant` with `outcome` `refused` and a `reason_code`: `share_to_self`, `share_date`, `share_principal` or `share_not_allowed`. A PIM refusal is `pim_refused`. `share.revoke` when you revoke one. Your security team may be alerted to a share with a guest account, or to many shares by one person in a short time.

## Troubleshooting

| Problem | What to do |
| --- | --- |
| No **Share** button | Sharing is off in your Keyring, the vault uses access policies, or the secret has a reveal limit |
| "Not shared" with the roles named | Ask whoever looks after the vault for one of them, or ask them to share it |
| The person still can't read it | Azure can take a few minutes. If PIM said it needs approval, it isn't on until someone approves it |
| The picker finds nobody | Type their exact email address or object ID. If the picker says Keyring can't search the directory, ask whoever runs Keyring about the Graph permissions |
| A share is **Overdue** | Your tenant has no PIM, so Azure didn't remove it. Select **Revoke** |

## Related walkthroughs

- [02 Secrets](02-secrets.md)
- [10 Access](10-access.md)
- [13 Password policy and reveal limits](13-password-policy-and-reveal-limits.md)
- [14 Access review report](14-access-review.md)

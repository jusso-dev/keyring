# Getting started

This walkthrough shows how to sign in to Keyring, find your way around, find a vault and an item, keep your favourites close with pins, and sign out.

## Who this is for

Everyone who uses Keyring.

| You need | Where | Why |
| --- | --- | --- |
| A work account in your organisation's Entra ID | Your tenant | Keyring signs you in with Microsoft. There is no separate Keyring password |
| Reader | The vault, its resource group or its subscription | To see the vault in Keyring's list |
| A Key Vault role, such as Key Vault Secrets User or Key Vault Reader | The vault | To see what is inside it |

## Before you start

- Have the address of your Keyring, such as `https://keyring.example.com`.
- Ask whoever looks after your vaults for the roles above if you don't have them yet.

## Steps

### Sign in

1. Open Keyring's address in your browser.

   **Sign in to Keyring** shows how long you can stay signed in. New installation examples allow 15 minutes without activity and 720 minutes (12 hours) from sign-in. Your installation can use different limits.

   ![The sign-in page.](../images/screenshots/sign-in.png)

2. Select **Sign in with Microsoft**, and sign in with your work account.

   Your organisation's usual sign-in rules apply, such as multi-factor authentication. You come back to Keyring's home page, with your name at the top right.

### Find your way around

3. Look at **Home**.

   It sums up every vault you can see: when things expire, open Defender alerts, how the vaults are set up, and **Vaults to check first**. Each part links to the page with the rest. If your Keyring allows permanent deletes, it also says "Permanent deletes are turned on for this Keyring."

   Everything you do in Keyring happens as you: if you can't do something in the Azure portal, you can't do it here.

   ![The home page.](../images/screenshots/home.png)

4. Use the menu on the left. On narrow screens, scroll the navigation row sideways below the header. It has four groups. **Vault**: **Secrets**, **Certificates** and **Keys**. **Across vaults**: **Vaults**, **Environments**, **Expiry**, **Vault health**, **Defender alerts** and **Search**. **Governance**: **Audit**, **Access**, **My access** and **Executive reports**. **Tools**: **Generator**.

   Secrets, Certificates, Keys, Audit, Access and My access are about one vault at a time. Expiry, Vault health, Defender alerts and search cover every vault you can see, and Environments compares up to 8 of them at a time. Audit opens reports across your vaults until you choose one.

### Choose a vault

5. Select **Vaults**.

   You see every vault your account can see in Azure, with its subscription, resource group, location, owners, access model, soft delete, purge protection and whether its audit logs are on. A narrower window leaves out some of the columns. "Seeing a vault here doesn't always mean you can open its secrets": that needs a Key Vault role as well.

   ![The vault list.](../images/screenshots/vaults.png)

6. Narrow the list if it is long: type in **Search**, pick a **Subscription**, or open **Filter** and type a **Tag** such as `env` or `env=prod`, then press Enter or select **Apply**. **Clear** removes the filters.

7. Select **Open** on the vault you want. If it isn't listed but you know you can use it, type its name under **Open a vault that isn't listed** (or **Open a vault by its name** when the list is empty).

   Keyring shows that vault's secrets. After **Open** it also says "Now working in kv-payments-prod." The top bar now shows **Vault** and the vault's name, with **Change vault** to pick another.

   Until you choose one, **Secrets**, **Certificates**, **Keys**, **Access** and **My access** in the menu open the list of vaults.

### Search every vault

8. Type part of a name in the search box at the top of every page and select **Search**.

   The **Search** page finds secrets, certificates and keys in every vault you can see, by name, tag (such as `env=prod`), description, owner or content type. Only names and properties are read, never values. Choose **Vault** and **Type** beside the search field. Open **Filter** for **Status**. Results are grouped by vault, and each name opens the item.

   ![Search results across vaults.](../images/guides/01-search.png)

   A search is up to 100 characters. If you can see more vaults than Keyring searches at once, it says so and searches the first ones by name; pick a vault to search the others.

   If a vault or item type could not be searched, the results name the gap. A count starting with *At least* covers only the lists that answered. A vault heading marked `≥` has missing lists. Filter by type to check a readable list separately. The 500-result display limit is independent of these gaps. Narrow the query to see matches beyond the first 500.

### Pin and come back

9. Open a vault's list or an item, and select **Pin** beside its heading.

   The vault or item is added to **Pinned** on the home page and the vault list. **Recently opened** there lists the last 10 items you opened. **Clear** empties them.

   Pins live in your browser only (names and addresses, never values). They are cleared when you sign out, or are signed out. If your browser blocks site data, there is no **Pin** button and Keyring works the same without it.

### Stay signed in, and sign out

10. Select **Status** beside your name. Compare each effective limit with the recommendation. The first limit reached ends the session. Only the deployment administrator can change these settings.

    Check **Audit delivery** and **Email notifications** on the same page. A timestamp means the ingestion service accepted a batch. Waiting includes retries. Losses cover this process since it started. After a restart, the previous delivery time and losses are unknown. Report a growing backlog, degraded status or lost events to your administrator. Select **About** beside **Status** for the build version, source commit, licence and support details.

    ![Status compares session limits and shows that audit delivery is off on this installation.](../images/guides/01-session-status.png)

11. With JavaScript on, typing, pressing a button or scrolling with the wheel tells Keyring you're working. Background requests don't count. Before the idle limit, choose **Stay signed in** to keep working across tabs. When the total time is nearly up, save your work. You can only start a new session by signing in again.

    When either the idle or total limit is reached, unsaved text is lost and the browser returns to sign-in. A sleeping tab can take until it wakes. Without JavaScript, use a link or submit a form before the deadline. Browsers that don't identify a navigation as user-initiated may need you to sign in again sooner. The server checks the limits even if a page remains visible.

    If you confirm your identity or sign in again as the same person in another tab, Keyring keeps the text on the original page until its deadline. The form belongs to the previous sign-in. Reload before saving and re-enter your changes. Reloading discards the old text. If another person signs in or the session ends, the old page closes.

    ![An edit form keeps its draft and warns that sign-in was renewed in another tab.](../images/guides/01-renewed.png)

12. Choose **Lock** before stepping away. This ends the local session, including pending imports and uploads. Wait for **Keyring is locked**. Keyring asks Microsoft for a fresh sign-in but cannot force one. Someone at an unlocked computer can clear cookies to remove the lock marker, and Microsoft might still have a session. Always lock the computer when you leave it.

    ![The locked page asks you to sign in again.](../images/guides/01-locked.png)

13. Choose **Sign out** when finished. Keyring ends the session first, then asks Microsoft to sign you out when the provider offers sign-out. Complete any Microsoft prompts. If Microsoft is unavailable, the local session still ends.

    Other tabs check for sign-out a few seconds later. A tab showing a value hides it and stays open to try to clear the clipboard. At expiry, the tab hides the value immediately and gives the clipboard clear up to 1.5 seconds once visible before leaving. Browsers can refuse clipboard access, so check it yourself. Close all tabs on a shared device. Neither action can retrieve a copy or download.

## What Keyring checks

| Check | What you see |
| --- | --- |
| Either session limit has been reached | **Sign in to Keyring** with "Your session has ended. Sign in again to carry on." |
| You were signed out while saving a form | "You were signed out before that was saved, so nothing changed. Sign in again, then enter it again." |
| You can't see any vaults | Home says "Azure lists no vaults for you. One shows here once you have the Reader role on it." **Vaults** says "You can't see any vaults yet." with what to ask for: the Reader role where your team's vaults live, plus a Key Vault role |
| A form came from somewhere other than Keyring, or from a tab opened before you last signed in | "This request didn't come from Keyring, so it was refused. Go back to Keyring and try again." or **That didn't go through** |
| You have two vaults open in two tabs | Each tab stays on its own vault. A form saves to the vault that its page names |

## What is recorded

Keyring writes `session.sign_in` when you sign in, `session.sign_in_failed` when a sign-in fails, `session.sign_out` when you lock or sign out and `session.expired` when a session runs out, or makes way for a newer one. Selecting **Open** beside a vault in the list writes `settings.vault.set`. Opening a vault by name under **Open a vault that isn't listed** does not write this event. Browsing and searching write no audit event unless the request is refused or denied. A protected link that redirects you to sign in can write `session.sign_in_required`.

## Troubleshooting

| Problem | What to do |
| --- | --- |
| **Your organisation needs to approve Keyring** | An admin hasn't granted consent for Keyring's app registration. Ask whoever runs Keyring |
| **Please sign in again** | Your organisation wants a fresh sign-in, for example to check a second factor. Sign in again |
| **Microsoft sign-in said no** | Entra ID wouldn't let Keyring act for you. Ask whoever runs Keyring, with the code shown |
| A vault you expect isn't listed | You need Reader on it. Role changes can take a few minutes to apply |
| **Can't reach this vault** | Nothing answered at that name. Check the name first. If it's right, the vault is on a private network that Keyring can't reach: ask whoever runs Keyring |
| **This vault is blocked from here** | The vault only takes calls from certain networks, and Keyring isn't on one. Ask whoever runs Keyring |

## Related walkthroughs

- [02 Secrets](02-secrets.md)
- [10 Access](10-access.md)

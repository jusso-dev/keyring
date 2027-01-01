# Access

This walkthrough shows how to see who can reach a vault and each item in it, what the disabled buttons tell you, how to turn on a role you are eligible for through Privileged Identity Management (PIM) from the "You don't have access" page, how to ask the vault's owners for a role when PIM isn't available, and how to read and switch off your own roles on **My access**.

## Who this is for

| To do this | Azure role | Where |
| --- | --- | --- |
| See the **Access** page and each item's **Access** section | Reader | The vault |
| Ask the vault's owners for a role | None, if your Keyring has access requests turned on. Without Reader the request goes to Keyring's admins, as Keyring can't see who the owners are | |
| Turn on a role through PIM, see **My access**, turn a role off | An eligible PIM assignment of a Key Vault role (Entra ID P2 or Governance), and Reader on the vault: without it there is no **Activate**, and **My access** can't open | The vault, above it, or one item in it |

## Before you start

- Choose the vault.
- For PIM, know whether your organisation has made you eligible for a role, and whether it needs a reason, a ticket or an approver.

## Steps

### See who can reach a vault

1. Select **Access**.

   Every role assignment on the vault or above it that reaches its contents is listed, including ones made on the resource group or subscription, with **Who**, **Type**, **Role** and **Comes from**. Ones made on a single secret, certificate or key aren't in the list: a line under it says how many there are. "People, groups and apps are shown by their Entra object ID and type, with a link to them in the Azure portal. Keyring doesn't look up their names." When Azure reports `principalType: Unknown` — which happens for deleted accounts, newly created or invited accounts still replicating in Entra ID, or failed directory lookups — **Type** shows **Unknown (check in Entra ID)** so you verify the object ID in Entra ID before removing access.

   ![The Access page.](../images/guides/10-access.png)

2. Read the badges:

   - **Eligible**: "a PIM assignment the person has to turn on first".
   - **Can grant itself access**: "the role can add a role or policy that reaches the contents, whether or not it reaches them already", such as Owner, or Key Vault Contributor, which can add an access policy, or change a vault back to using them.

3. Select **Download CSV** for a spreadsheet of the list. It includes roles on single items. Check the final rows before counting assignments. `NOT READ` names an unavailable source, `PARTLY READ` flags gaps such as missing eligible assignments and `CUT OFF` means Keyring reached its limit of 50 different role definitions. The assignments remain listed. Check unresolved roles in Azure before deciding who can read an item. A `NOTE` describes information outside the review.

4. Open a secret, certificate or key to see its own **Access** section, which adds roles given on that one item. A certificate's section also counts what was given on the secret and key that hold its private key.

   On a vault that uses **access policies**, the page lists each policy by object ID with what it allows, and marks those that read secret values. It also lists the role assignments that can change the vault, and so add a policy.

### Read the permission hints

5. Look for buttons that are disabled with "Needs" and a role beside them, such as "Needs Key Vault Secrets Officer".

   Keyring reads your permissions from Azure and keeps them for five minutes, so a new role can take that long to show. Opening **My access** makes it ask again. It is only a hint: Key Vault still decides when you use the button.

### Turn on an eligible role through PIM

6. Try what you need, such as **Show value**. If Azure says no, you see **You don't have access**, with "What to ask for:" and the role. If the button is disabled already, select the role named beside it: that opens **My access**, where eligible roles have **Activate**.

7. If you're eligible for that role, the page also says so, with **Activate** and the role's name. Select it.

   The **Activate** page says the role, where it applies, and whether PIM needs someone to approve it.

8. Pick **How long**, up to what PIM allows for the role. Fill in **Why you need it** (5 to 200 characters), and **Ticket system** and **Ticket number** if PIM asks for them.

9. Select **Activate** and the role's name.

   One of three things happens:

   - **Role turned on**: the role is on for the time you picked. "Key Vault can take a few minutes to see it." Select **Back to what you were doing**.
   - **Waiting for approval**: PIM turns it on once an approver says yes. **My access** shows it waiting, and **Open PIM in the Azure portal** lets you follow it.
   - PIM refused it, and nothing was turned on, with Azure's code under "Details:".

### Read and change your own roles

10. Select **My access**.

    It lists your own Key Vault roles that reach this vault: **On now** with when each **Ends**, **Starting later**, **Eligible** with **Activate**, and **Waiting for approval**. Keyring reads these roles and requests from Azure each time. Opened with the role named beside a disabled button on an item's page, it also has the roles given on that item alone. Without PIM, it lists the roles that Azure says you have.

    ![My access.](../images/guides/10-my-access.png)

11. Select **Deactivate** beside a role you turned on, to switch it off before its time runs out.

    Keyring says "Role turned off. Key Vault can take a few minutes to see the change." In the first five minutes it says "PIM keeps a role on for its first five minutes, so it's still on. Turn it off again in a few minutes."

### Request access when PIM isn't available

Whoever runs Keyring can turn this on (email on, with `access-requests` in its notice types). If it is off, the pages are as above: ask whoever looks after the vault for the role named under "What to ask for:".

12. On the "You don't have access" page with no **Activate**, read "You can ask this vault's owners for" the role, and select **Request access**.

    You can also start from **My access**, which keeps the item you came from: under **Request access**, select **Request** and the role, for each Key Vault role you neither hold nor are eligible for.

13. On the **Request access** page, pick **For**: "Only the" item you were on, or "The whole vault". From **My access** you have that choice when you came there from an item's page; otherwise the request is for the whole vault.

    The page says who it goes to: the owners named in the vault's `keyring-owners` tag, or Keyring's admins when it names nobody. Keyring tries to send you a copy. Delivery depends on the email settings and limits.

14. Fill in **Why you need it** (5 to 200 characters) and, if you have one, **Ticket**.

    Don't put secrets or personal details in the reason. Keyring writes it to its audit log with your name. "The email shows it only when it has nothing in it that a mail app could make a link of: a web or email address, but also 10:30, v1.2 or a long number."

15. Select **Send request**.

    **Access request submitted** shows the role, vault and scope. Check that you asked for just the intended item. Contact the owner immediately if you picked the wrong scope. There is no pending request in Keyring to cancel. A submission confirms neither email delivery nor access. Keyring attempts a separate copy to your sign-in address when eligible. If the email queue is full or shutting down, the form keeps your reason, ticket and scope so you can retry.

    ![The requester can check the role, vault and single-secret scope.](../images/guides/10-request-submitted.png)

16. If you need access today, follow up with the vault owner. The [owner’s email](12-notifications.md#access-requests) names the requester, role, scope, time, reason and ticket where display rules allow. For one item, the owner should verify the request and use that item's `Access control (IAM)` in Azure. Assigning the role on the vault reaches all its items. With sharing on, a request for **Key Vault Secrets User** on one secret can link to [Share](16-share-secret.md) instead. Without PIM, someone must revoke a time-limited share by hand.
17. After the owner confirms the grant, allow a few minutes. Select **Back** and retry the original action. Keyring does not monitor approval. If access still fails, confirm the signed-in identity, item, vault and assigned role with the owner. A second request for that role and vault within an hour sends nothing.

Access requests need [email settings](../deploy.md#access-requests) and `access-requests` in `KEYRING_NOTIFY_TYPES` (default none). `KEYRING_SHARING` defaults to false. The receipt needs no additional roles or settings.

Not yet confirmed on a real tenant: the request on a tenant without PIM, the owners from the vault tag, and the portal link. See the "Access requests" section of [real-vault-checklist.md](../real-vault-checklist.md).

## What Keyring checks

| Check | What you see |
| --- | --- |
| You can't read role assignments | A message and "What to ask for:" with the role (usually Reader), not an empty table |
| No PIM in your tenant, no eligible role, or no Reader on the vault | The "You don't have access" page with no **Activate** |
| PIM couldn't be read for the role's settings | "Keyring couldn't read this role's PIM settings, so it asks for a reason and offers up to" 8 hours. PIM checks the request either way |
| You asked for longer than PIM allows | "PIM allows this role for up to" the maximum. "Pick a shorter time." Nothing is sent to Azure |
| PIM wants you to confirm it's you | Keyring sends you to sign in with the challenge and back to the form |
| The role is already on | The role "was already on", "so nothing was changed". If you turned it off in the last few minutes, Azure may still be ending it: wait, then try again |
| You reload the page that says the role is on, or go back to it | "This form was sent already". Nothing is sent to PIM. **Open My access** shows how things are |
| An eligibility starts later | **Eligible** shows when it starts, with no **Activate** |
| You asked for the same role on the same vault within the hour | **You've already asked**, even if the first was for another item in it. "Keyring sends one request for each role and vault an hour." Nothing more is sent, so tell the owner who has your first request |
| You have 10 requests from the last hour, across every vault and role | **That's as many as you can ask for now**, and nothing is sent until an hour has passed since one of them |
| You can't see the vault in your vault list | The request goes to Keyring's admins. If Key Vault doesn't know the vault either, "Azure doesn't list this vault for you", and nothing is sent |
| The reason is too short or too long | "Give a reason of 5 to 200 characters." |
| The ticket doesn't fit | "Leave the ticket empty, or give one that matches" the pattern, or, with no pattern set, "Use up to 64 characters with no spaces." |

## What is recorded

Keyring writes `role.activate` when you turn a role on, `role.deactivate` when you turn it off and `access.request` when you request access. A request over the hourly limit is `access.request` with `outcome` `refused` and `reason_code` `rate_limited`.

Full records can include the role, scope, activation duration, reason and ticket when available. With `KEYRING_AUDIT_MINIMISE=true`, Keyring omits these fields from both the console audit log and the events sent to Log Analytics.

Normal visits to **Access** and **My access** write no event unless the request is refused or denied. Downloading the access CSV writes `export.csv`.

## Troubleshooting

| Problem | What to do |
| --- | --- |
| Turned on, but still "You don't have access" | Key Vault can take a few minutes to see a new role. Wait a minute and select **Back to what you were doing**, or reload the page |
| A button stays disabled after the role is on | Keyring remembers what you may do for five minutes. Open **My access**, which makes it ask Azure again, then go back to the page |
| Object IDs instead of names | Keyring doesn't look up names. Select the ID to open it in the Azure portal |
| No **Request access** on the page | Requests are off in your Keyring, or the page offered **Activate** instead. Ask whoever looks after the vault for the role |
| You sent a request and nothing happened | Keyring keeps no request and grants nothing on its own. Ask the vault's owners directly, and check **My access** once they say it is done |
| The **Share** link in an access request email refuses to share | Sharing still checks your own Azure roles (Owner or User Access Administrator, or Key Vault Data Access Administrator without PIM) and refuses secrets with a reveal limit or vaults using access policies (see [16 Share a secret](16-share-secret.md)) |

## Related walkthroughs

- [00 About these walkthroughs](00-about.md)
- [12 Notifications people receive](12-notifications.md)
- [14 Access review report](14-access-review.md)

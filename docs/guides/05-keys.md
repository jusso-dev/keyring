# Keys

This walkthrough covers keys: create one, set a rotation policy so Key Vault makes new versions on a schedule, rotate one now, read its versions and public key, and what Keyring deliberately doesn't do with keys.

## Who this is for

| To do this | Key Vault role | Where |
| --- | --- | --- |
| List and view keys, copy public keys | Key Vault Reader, or Key Vault Crypto User | The vault |
| Create, rotate, set the rotation policy, edit details, enable or disable, delete and recover | Key Vault Crypto Officer | The vault |

## Before you start

- Know what the key is for (encrypt, sign or wrap other keys), so you can pick the type.
- An HSM-protected key needs a Premium tier vault.

## Steps

### Read the list

1. Select **Keys**.

   Only public key material is shown here. The list shows each key's status, description, owner, when it was created and when it expires. A narrow window leaves out the created date and the description. Open a key to see those and its tags. Links above the list count the expired, expiring and disabled ones, and **Search** and **Status** narrow it. Open **Filter** for **Tag** and **Owned by me**, then select **Apply**.

   ![The keys list.](../images/screenshots/keys-list.png)

### Create a key

2. Select **Create a key**.

3. Fill in **Name**, and pick the **Key type**. RSA 3072 is the recommended default. "EC keys are smaller and faster but can only sign."

4. Change the rest if you like:

   - **Protect with a hardware security module (HSM)**: needs a Premium tier vault.
   - **Expires**: a date in UTC, or blank for no expiry.
   - **Description**, **Owner** and **Notify**, and the **Tags** rows.
   - **Allowed to**: leave all unticked for the usual set for the key type.

5. Select **Create key**.

   Keyring says "Created" and the name, and opens the key.

### Read a key

6. Open the key.

   The page shows its type and allowed operations, the **Public key** as PEM and JWK with **Copy PEM** and **Copy JWK**, the **Rotation policy** and **Versions**. Copying the public key does not include the private key. A key given a start date in the portal or the CLI is marked **Not active yet** and shows **Active from** until that date.

   ![A key's page.](../images/screenshots/key-detail.png)

### Set a rotation policy

7. Select **Rotation policy**.

   ![A key's rotation policy.](../images/screenshots/key-rotation.png)

8. Under **Rotate**, pick **A number of days after each version is made** or **A number of days before each version expires**, and fill in **Number of days** (at least 7). Counting back does nothing for a key whose current version has no expiry date: rotate it once by hand, and the policy sets one on the new version.

9. Fill in **Each version expires after** (days, at least 28, longer than the rotation period) and **Send a near-expiry event** (days before expiry, at least 7). "Leave a field blank to turn that part off."

10. Select **Save policy**.

    Keyring says "Saved the rotation policy for" the name. If the current policy has parts this form can't show, the page lists them first and asks you to tick **Replace the whole policy with what's on this page** before it saves over them.

### Rotate now

11. On the key's page, select **Rotate now**.

    "Key Vault will make a new version of the key, and it becomes current." "Older versions stay, so data encrypted or signed with them can still be decrypted or verified." For a key that is disabled the page says instead that the version it has stays disabled, and that the new one may be enabled. **Used by in the last 30 days** below lists what used the key lately.

12. Select **Make a new version**.

    Keyring says "Rotated" and the name, the new version, and "Older versions still work for decrypting and verifying.", or for a key that was disabled, "The version before it is still disabled." The new version has an expiry date only if the rotation policy sets one. To add one, tick the key on the list and use **Set expiry date** under **With selected**.

### Edit details, disable, delete

13. **Edit details** changes the description, owner, notify and tags of the current version, with no new version. **Disable**, **Enable** and **Delete**, under **More**, and **Deleted keys** and **Recover** work as for secrets (see [02 Secrets](02-secrets.md)).

## What Keyring deliberately can't do with keys

- Export a private key from **Keys**. The Keys client has no export, backup, release, decrypt, unwrap or sign call. The `no_route_can_reach_private_key_operations` test checks those paths in its source. If a certificate owns the key, [Certificates](04-certificates.md) can download its backing secret with the private key when the key is exportable and you have permission. Reveal limits can block that download.
- Encrypt, decrypt, sign, verify, wrap or unwrap. Apps do that with Key Vault directly, with their own identity.
- Import a key you made elsewhere. Use the Azure CLI.
- Change a key that belongs to a certificate. "This key belongs to the certificate" and its name. "Change it from the certificate."
- Managed HSM. Keyring works with Key Vault vaults only.

## What Keyring checks

| Check | What you see |
| --- | --- |
| EC key with encrypt or wrap ticked | "EC keys can only sign and verify. Pick an RSA key to encrypt or wrap keys." |
| HSM on a Standard vault | "This vault can't make HSM-protected keys. It needs the Premium tier. Untick HSM, or use a Premium vault." |
| The name is taken | "There's already a key called" the name. "Pick another name, or open it and rotate it." |
| A deleted key has the name | "A deleted key called" the name "is still being kept. Recover it from deleted keys, or pick another name." |
| Rotate before expiry with no expiry set | "Rotating before expiry counts back from expiry, so set an expiry too." |
| Rotation too close to expiry | Key Vault needs at least 7 days between a rotation and the version's expiry, and the message says how many days to pick |
| Somebody changed the policy after you opened the form | Nothing was saved, and the page says so. The form comes back as the policy is now, with a list of what yours had instead |
| Key Vault refused the policy | "Key Vault didn't save the policy. Nothing was changed." with "Key Vault said:" and its message |
| Permanently deleting a key | The confirmation adds "Anything encrypted with this key can never be decrypted again. Only do this if you're sure." |
| Your Keyring needs its audit records before a permanent delete | **Auditing is unavailable**: "Nothing was read or changed. Try again in a few minutes" |

## What is recorded

| Action | Keyring audit action |
| --- | --- |
| Create | `key.create` |
| Rotate now | `key.rotate` |
| Save the rotation policy | `key.rotation_policy.set` |
| Edit details | `key.update` |
| Disable or enable, delete, recover, permanently delete | `key.enabled.set`, `key.delete`, `key.recover`, `key.purge` |

Copying the public key writes nothing. `key.create`, `key.rotate`, `key.update`, `key.enabled.set` and per-item `key.bulk_update` record the key version.

## Troubleshooting

| Problem | What to do |
| --- | --- |
| The Azure portal shows a near-expiry notice on a key that Keyring says has no rotation policy | Key Vault gives every new key a default policy (a notice 30 days before expiry). Keyring treats that as no policy set |
| **Rotate now** is missing | The key belongs to a certificate. Renew the certificate instead |
| Rotated, but an app still uses the old version | Apps that name a version keep using it. Apps that ask for the key by name get the new one. **Used by** groups operations by key name across all versions; to see which specific version an app called, inspect `RequestUri` (or `requestUri_s` / `id_s` in `AzureDiagnostics`) in Key Vault's Log Analytics diagnostic logs |
| Rotated the wrong key by mistake | Azure Key Vault can't delete a key version or roll the current version back to an earlier one. Open the key, select **More**, and select **Disable**: that disables only the mistaken new current version while older versions stay enabled, so apps pinned to the previous version keep working and unversioned calls stop using the new version. To turn individual older versions on or off, use the Azure portal or CLI |
| An older key version was disabled while storage or a database still needs it | Open the key and look under **Versions**: Keyring marks disabled older versions with a **Disabled** badge and shows the exact version ID. Keyring only toggles the current version, so re-enable the older version in the Azure portal or with `az keyvault key set-attributes --vault-name <vault> --name <key> --version <version-id> --enabled true` (needs Key Vault Crypto Officer). Older versions immediately start decrypting and unwrapping again once enabled |

## Related walkthroughs

- [04 Certificates](04-certificates.md)
- [08 Expiry dashboard, age view and expiry emails](08-expiry.md)
- [09 Vault health](09-vault-health.md)

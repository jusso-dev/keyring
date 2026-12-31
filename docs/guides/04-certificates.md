# Certificates

This walkthrough covers certificates: create one in Key Vault, upload one you already have (after a preview of what is in the file), change what happens near expiry, download the public certificate and, where allowed, the private key, and edit its details.

## Who this is for

| To do this | Key Vault role | Where |
| --- | --- | --- |
| List and view certificates, download `.cer` and PEM | Key Vault Reader | The vault |
| Download with the private key | Key Vault Certificate User (it can also read secret values, so give it on the one certificate where you can) | The vault, or the one certificate |
| Create, upload, change renewal, edit details, enable or disable, delete and recover | Key Vault Certificates Officer | The vault |
| See the vault's issuers when creating | Key Vault Certificates Officer. Without it, only self-signed is offered | The vault |

## Before you start

- For a certificate from a certificate authority, an issuer must already be set up on the vault in the Azure portal. Keyring doesn't manage issuers.
- For an upload, have the `.pfx` or `.p12` file and its password, or a `.pem` file holding the certificate and an unencrypted PKCS #8 key (`BEGIN PRIVATE KEY`). Up to 256 KB.

## Steps

### Read the list

1. Select **Certificates**.

   The list shows each certificate's status, description, owner, expiry and thumbprint. A narrow window leaves out the thumbprint and the description. Open a certificate to see those and its tags. Links above it count the expired ones, those expired or expiring within 30 and 90 days, and the disabled ones.

   ![The certificates list.](../images/screenshots/certificates-list.png)

2. Filter with **Search** (a name, tag, owner, description or thumbprint) and **Status**. Open **Filter** for **Tag** and **Owned by me**, then press Enter or select **Apply**.

### Create a certificate

3. Select **Create a certificate**.

4. Fill in **Name**, **Main name (common name)** (such as `app.example.com`), any **Other names**, one per line, and **Valid for** in months (1 to 120).

5. Pick the **Issuer**: **Self (self-signed)**, or an issuer already set up on the vault.

6. Under **Ownership and notes**, fill in **Description**, **Owner**, **Notify** and the **Tags** rows if you like.

7. Open **Key, format and renewal options** to change the defaults:

   - **Key type**: RSA 2048 works with almost everything.
   - **Allow the private key to be downloaded**: needed if the certificate will be installed outside Azure. Untick to keep the key in Key Vault for good.
   - **Stored as**: PFX or PEM.
   - **Near expiry**: **Renew automatically**, **Email the vault's certificate contacts** or **Do nothing**, and **Days before expiry**.

8. Select **Create certificate**.

   A self-signed certificate is usually ready in a few seconds: Keyring says "Creating" and the name, "This usually takes a few seconds." One from an issuer says "It appears once the issuer signs it." Its page shows **Certificate request:** and the status, with **Check again** and **Cancel this request**. Until it is issued, the list shows it as **Not issued yet**.

### Upload a certificate

9. Select **Upload a certificate**. To replace one that is there, such as one about to expire, open it and select **Upload a new version** instead: the name is filled in, so a slip can't make a second certificate, and **Enabled** and the private key choice start as that certificate has them.

10. Choose the **Certificate file**, type the **Password** if the `.pfx` has one, and fill in **Name** and the optional fields. Untick **Allow the private key to be downloaded later** to keep the key in Key Vault.

11. Select **Check the file**.

    If the preview says a request is pending, select **Check the request**. A renewal can be waiting while the previous certificate is still current. Key Vault refuses an upload until the request ends. If Keyring couldn't check, reopen the certificate and verify the request status before continuing. If the status stays unavailable, ask a Certificates Officer to check in the Azure portal.

    ![Upload preview showing a pending renewal above the current certificate details.](../images/guides/04-pending-renewal.png)

    For a request marked "Waiting to be signed", have the person handling the request take the signing request to the certificate authority and merge its response in the Azure portal or CLI. A returned public certificate alone cannot be uploaded as a new key pair. After a merge, choose **Check again** and compare the current thumbprint and expiry with the issued certificate. Stop there if they match. For a separate replacement file, start a fresh preview against the current version.

    The preview, headed **Upload** the name **to** the vault, shows the subject, other names, issuer and validity, and any other certificates in the file (for `.pem` files with a chain, Keyring puts the leaf certificate first and follows its issuer chain before uploading to Key Vault, preferring an intermediate whose issuer is also in the file when cross-signed intermediates are present, treating cross-signed alternate CA certificates whose subject matches an issuer in the chain as part of the chain without warning, removing byte-identical duplicate certificate copies, flagging any certificate in the chain or extra list that has already expired or isn't valid yet, and warning if the file also holds unrelated certificates outside the leaf's issuer chain — noting that they are still included in the upload). "Nothing has been saved yet." If a certificate with that name exists, it says the file becomes its new current version and shows the current subject, thumbprint and expiry. Anything you left blank, such as the owner or a tag, keeps what the certificate has now, and the page names each one that the upload replaces, with what it was. It also says when the upload turns a disabled certificate back on, ends automatic renewal, or changes whether apps can read the private key.

12. Select **Upload to** the vault, or **Upload as a new version**. Or select **Start again**.

    Keyring says "Uploaded" and the name. Only one certificate preview waits per session, in memory for up to 10 minutes. A completed upload, restart, sign-out, **Start again** on that preview or reopening the upload form in any tab or vault clears it. If a busy certificate stops confirmation before the file is taken, retry from the same preview within its original 10 minutes once issuance finishes. **Start again** on an outdated preview leaves a newer one alone. Check the current thumbprint before retrying an interrupted upload. Apps pinned to a specific version keep requesting it.

    Tell the verified owner which vault, certificate, version and thumbprint changed. Ask them to check each app's configured version and the certificate it actually serves after reload. **Who used it** can show earlier reads, but cannot tell you which apps still have a cached copy. Keep the old version available until the owner confirms the switch.

### Change what happens near expiry

13. Open the certificate. Under **Policy**, beside **Near expiry**, select **Change**.

    ![Renewal settings.](../images/screenshots/certificate-renewal.png)

14. Pick **Renew automatically**, **Email the vault's certificate contacts** or **Do nothing**, set **Days before expiry** if you like, and select **Save**.

    Keyring says "Saved what happens near expiry for" the name. Only this setting changes.

### Download

15. On the certificate's page:

    - **Download .cer** or **Download PEM (public)** for the public certificate. Each older version in **Versions** has a `.cer` link of its own.
    - **Download with private key**, shown only when the policy allows the key to be downloaded, the certificate is enabled and it has no reveal limit. None of these show until it is issued.

    ![A certificate's page.](../images/screenshots/certificate-detail.png)

16. For the private key, read the confirmation, type the certificate's name, fill in **Reason** if asked, and select **Download with private key**.

### Edit details, disable, delete

17. Select **Edit details** to change the description, owner, notify, reveal limit and tags of the current version, then **Save changes**. Nothing else about the certificate changes and no new version is made.

18. **Disable**, **Enable** and **Delete**, under **More**, and **Deleted certificates** and **Recover** work as for secrets (see [02 Secrets](02-secrets.md)). Deleting a certificate takes its key and backing secret with it. **Deleted secrets** and **Deleted keys** show them as **Managed by a certificate**, with no **Recover**: recover the certificate, and both come back. A deleted certificate's page also offers **See audit history** to check who deleted it, and warns when purge protection is off on the vault.

## What Keyring checks

| Check | What you see |
| --- | --- |
| Key Vault refused the create | "Key Vault didn't create the certificate. Check the details and try again." with "Key Vault said:" and its message |
| Too many days before expiry | Up to 27 days for each month the certificate is valid |
| The certificate was signed outside Key Vault | "This certificate was signed outside Key Vault, so Key Vault can only remind the vault's contacts. It can't renew it." **Renew automatically** isn't available |
| Somebody changed what happens near expiry after you opened the form | Nothing was saved, and the page says so. The form comes back as it is now, with a list of what yours had instead |
| A renewal action is already set | **Do nothing** is disabled: "Key Vault won't remove an action once set" |
| The file can't be read | "Keyring can't show what's in this file, but Key Vault may still accept it." Key Vault checks it on upload |
| The `.pfx` has a password | "This .pfx is protected by its password, so Keyring can't show what's inside without opening it." Key Vault says if the password is wrong |
| The certificate has already expired | "This certificate has already expired." on the preview |
| The certificate starts later | "This certificate isn't valid yet", and from when, on the preview. Until then its page says **Not active yet** |
| A chain certificate has expired or starts later | Marked **Expired** or **Not valid yet** under **Also in the file** on the preview, with a warning to check the bundle |
| The key stays in Key Vault | **The private key can't be downloaded**: "You can still download the public certificate." |
| Not issued yet | **No certificate yet**: "Check the pending request on its page." |
| A request for the name hasn't finished | "A request for" the name "hasn't finished, and Key Vault takes nothing else for that name until it has." Wait for it, or cancel it on the certificate's page |
| A deleted certificate has the name | "A deleted certificate called" the name "is still being kept. Recover it from deleted certificates, or pick another name." |
| Your Keyring asks for a reason, fresh sign-in or healthy audit sink before a private key download, reveal-limit loosening or permanent delete | As for a secret, see [02 Secrets](02-secrets.md) |

## What is recorded

| Action | Keyring audit action |
| --- | --- |
| Create, cancel a pending request | `certificate.create`, `certificate.pending.cancel` |
| Upload | `certificate.upload` |
| Change renewal | `certificate.renewal.set` |
| Download with private key | `certificate.download_private_key` |
| Edit details | `certificate.update` |
| Disable or enable, delete, recover, permanently delete | `certificate.enabled.set`, `certificate.delete`, `certificate.recover`, `certificate.purge` |

Downloading the public certificate writes no event. `certificate.upload`, `certificate.download_private_key`, `certificate.update`, `certificate.enabled.set` and per-item `certificate.bulk_update` record the version (`certificate.create` has no version at request time because Key Vault issues certificates asynchronously). A private key download shows in Key Vault's log as a read of the certificate's backing secret.

## Troubleshooting

| Problem | What to do |
| --- | --- |
| Only **Self (self-signed)** is offered | You need Key Vault Certificates Officer to list issuers, or the vault has none |
| A self-signed certificate stays "Being created" | Select **Check again**. If it failed, the notice says so; select **Remove this request** and try again |
| A request is "Waiting to be signed" | Its issuer is `Unknown`, so Key Vault asks nobody to sign it. Take its signing request to a certificate authority and merge the signed certificate with the Azure portal or CLI. Keyring can't do either |
| "That request has ended" | The certificate has a newer request than the one your page showed. Nothing was cancelled |
| "A certificate request with this name hasn't finished" | Keyring holds a name, for secrets and keys too, for a certificate request that it made, until the request finishes or an hour has passed. Try the change again then, or cancel the request on the certificate's page if you don't need it |
| Upload refused: password probably wrong | Start again and type the password. If it's right, check that the certificate hasn't expired: Key Vault doesn't take an expired one in a `.pfx`. Key Vault's own message shows after "Key Vault said:" |
| "There's no private key in this version's file" | The policy allowed the download only after this version was made. Nothing was downloaded. The next version will have a key that can be |
| A PEM upload is refused | The key must be unencrypted PKCS #8 (`BEGIN PRIVATE KEY`), not PKCS #1 (`BEGIN RSA PRIVATE KEY`). Keyring puts the leaf certificate first automatically if the chain was in the wrong order |
| Uploaded to the wrong vault | Open the certificate in the wrong vault, select **More**, **Delete**, and confirm its name; then switch to the right vault and upload it there |

## Related walkthroughs

- [03 Tags, notes and owners](03-tags-notes-owners.md)
- [05 Keys](05-keys.md)
- [08 Expiry dashboard, age view and expiry emails](08-expiry.md)

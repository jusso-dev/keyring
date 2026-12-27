# Running checklist rows against a real vault

A few rows of the [real-vault checklist](real-vault-checklist.md) can run as a Rust test target, `tests/real_vault.rs`, against a throwaway vault. It covers 26 rows, and it is not full coverage. It checks Key Vault's side of each row, the REST answers Keyring depends on, not Keyring's own pages.

Why it exists: every other test runs against the mock Key Vault in `tests/support/`, and the first real run found two places where the mock was wrong. A row that runs on demand checks the mock against Key Vault again, for example before moving off API version 7.5.

## What is automated

| Row | Test name (after `mock_` or `real_`) |
| --- | --- |
| Secrets: Versions of a name that doesn't exist | `versions_of_a_name_that_doesnt_exist` |
| Secrets: Clearing an expiry date | `clearing_an_expiry_date` |
| Secrets: Recover then read | `recover_then_read` |
| Secrets: 409 for a soft-deleted name | `409_for_a_soft_deleted_name` |
| Keys: HSM key on a Standard vault | `hsm_key_on_a_standard_vault` |
| Certificates: Self-signed create | `self_signed_create` |
| Certificates: Change renewal | `change_renewal` |
| Certificates: Import onto a soft-deleted name | `import_onto_a_soft_deleted_name` |
| Certificates: BER-encoded PFX | `ber_encoded_pfx` |
| Secrets: Typed secret content type survives Key Vault | `typed_secret_content_type` |
| Secrets: Typed secret with a 25 KB value | `typed_secret_value_limit` |
| Secrets: Description length, as Key Vault counts it | `description_length` |
| Secrets: Description with line breaks | `description_with_line_breaks` |
| Secrets: Bulk tag change keeps the other tags | `tags_replaced_as_a_whole` |
| Keys: Tag rows round trip | `tag_rows_round_trip` |
| Keys: Key Edit details | `key_edit_details` |
| Certificates: Edit details keeps everything else | `certificate_edit_details` |
| Certificates: Does a certificate's tag reach its backing secret | `certificate_tag_and_backing_items` |
| Expiry and audit: Age: list gives the current version's created | `age_list_created` |
| Expiry and audit: Age: backing secrets marked managed | `backing_items_marked_managed` |
| Expiry and audit: Rotation tags on the list call | `rotation_tags_on_the_list_call` |
| Secrets: A name typed in another case | `name_in_another_case` |
| Secrets: A sixteenth tag | `a_sixteenth_tag` |
| Certificates: A change to the secret or key behind one | `managed_writes` |
| Certificates: What is behind a deleted certificate | `behind_a_deleted_certificate` |
| Certificates: Import over the name of a plain secret | `import_over_a_plain_secret` |

Each row has two tests:

- `mock_<row>` runs the steps against the mock and checks the answer Key Vault gave in the recorded run. It runs in a normal `cargo test` and calls nothing outside your machine.
- `real_<row>` is ignored by default. It runs the same steps against the real vault, then against the mock, and fails if the real answer differs from the recorded one, or if the mock and the real vault disagree. The failure message names the checklist row and the mock file to fix.

The three certificate rows were first run on 13-11-2026. Change renewal: each action replaces the last, but an empty `lifetime_actions` list is answered 200 and the old action stays, and a day count above 27 times the validity gets 400 `BadParameter`. Import onto a soft-deleted name gets the same 409 as for secrets, with inner code `ObjectIsDeletedButRecoverable`. BER-encoded PFX: Key Vault imports `tests/fixtures/test-ber.pfx`, which has indefinite lengths (see `tests/fixtures/README.md`). The twelve rows after those were first run on 22-11-2026. Two were findings in Keyring itself: "Get Deleted Key" sends the key's `kid` inside `key`, not at the top as the list does, and Key Vault's 25,600 limit on a secret value counts UTF-16 code units, not bytes. Both are fixed. The rest confirmed what Keyring assumed: tag values are limited to 256 UTF-16 code units, tags are replaced as a whole, a certificate's tags are copied to its backing secret and key, and list calls give the current version's `created` and mark backing items `managed`. If a later run answers differently, change the mock and the expected value together.

The last five rows haven't been run on a real vault yet. What they expect comes from Microsoft's documents or, where those say nothing, from what Keyring and the mock assume. The codes are the least certain part: `SecretManagedByKeyVault` is known only from other people's reports. `KeyManagedByKeyVault` was seen by hand on 11-11-2026 (see "Managed key" in the checklist).

The steps call Keyring's own clients in `src/azure/` (`SecretsApi`, `KeysApi`, `CertsApi`), so the code that was checked is the code that ships.

## What is not automated, and why

- Sign-in, on-behalf-of, `oid` and `tid`, consent and conditional access rows need a signed-in person. The test has no user.
- RBAC role rows (the smallest role for listing, reading or downloading) need an identity limited to that role. See the open questions.
- Browser, accessibility and deployment rows need a browser or an Azure deployment.
- The test does not create vaults. You make the vault, and the test only creates and deletes items inside it.

## How it gets a token

Keyring has no app-only path to Azure, and this does not add one. The test takes a Key Vault token from a file and puts it into a test session's token cache, through one hidden hook, `TokenCache::seed_token_for_tests` in `src/azure/token.rs`. The hook only stores a token. It does not fetch, exchange or refresh anything, and nothing in the app calls it.

The seeded token is treated as valid for 50 minutes. Nothing can refresh it: the test session's user token is already expired and has no refresh token. If Key Vault rejects the token, the test stops with "token expired, get a new one" and makes no call to Entra.

## Running it

1. Make a Standard vault named `kr-test-<something>` (at most 24 characters in all) with soft delete on, in a subscription you can delete from. Give your identity rights over secrets, keys and certificates in it (for example Key Vault Administrator).
2. Get a token and keep it outside the repository. Do not print it.

   ```sh
   TOKEN_FILE=$(mktemp)   # a new file only you can read
   az account get-access-token --resource https://vault.azure.net \
     --query accessToken -o tsv > "$TOKEN_FILE"
   ```

3. Run the real half. If your shell sets `HTTPS_PROXY` to a proxy that re-signs TLS (the tests then fail with `invalid peer certificate: UnknownIssuer`), unset it for this command. Don't turn off certificate checks.

   ```sh
   KEYRING_REAL_VAULT=kr-test-<something> \
   KEYRING_REAL_TOKEN_FILE="$TOKEN_FILE" \
   cargo test --test real_vault -- --ignored --test-threads=1 --skip real_defender_query
   ```

   The one left out needs another token: see below.

4. Delete the token file (`rm "$TOKEN_FILE"`). Add what you saw to "Record of runs" in the checklist, with no tenant-identifying values.

### The Defender alerts query

`real_defender_query_keeps_and_projects_both_casings` runs Keyring's own alerts pipeline (`ALERTS_PIPELINE` in `src/azure/defender.rs`) through real Resource Graph over four made-up rows: one with Resource Graph's PascalCase properties, one with the REST API's camelCase, one closed and past the 90-day window, and one not about a Key Vault. It checks that the first two are kept, in that order, with every field projected, and that the other two are dropped. It reads no real alert, so it works on a tenant without Defender for Cloud. It needs only an ARM token for someone who can read at least one resource:

```sh
ARM_TOKEN_FILE=$(mktemp)
az account get-access-token --resource https://management.azure.com \
  --query accessToken -o tsv > "$ARM_TOKEN_FILE"
KEYRING_REAL_ARM_TOKEN_FILE="$ARM_TOKEN_FILE" \
cargo test --test real_vault real_defender_query -- --ignored
rm "$ARM_TOKEN_FILE"
```

### Guard rails

- The vault name must be valid and start with `kr-test-`. Anything else fails before any request is sent. Name throwaway vaults that way, and never give a vault that name if it holds anything that matters.
- Items get random names (`kr-real-` and 8 hex digits) and values are fixed dummy strings.
- Every test deletes what it made, including when a step panics. It purges too, unless the vault has purge protection, in which case the items stay soft-deleted until retention ends and the test says so on stderr.
- If a cleanup step fails, the test says what was left behind, so you can remove it by hand.

## Adding a row

1. Write the steps as an `async fn` that takes a `&Target` and returns a small struct of what Key Vault did (status, code, or whether a field changed). Make names with `unique_name()` and register them with `t.cleanup.track(...)` before creating anything.
2. Write the answer from the real run as the expected value.
3. Add a `mock_` test that calls `mock_row`, and an ignored `real_` test that calls `real_row` with the mock file to fix on a mismatch.

A disagreement between a real answer and the mock is a finding. Change the mock to match Key Vault, with a test, as the checklist says, and record it.

## Open questions

- Should this run before every bump of the Key Vault API version?
- Should recorded replies be kept as fixtures? A scrubber that refuses any body with a secret value is part of the plan, but this spike does not record anything.
- Should it also run as an identity limited to a small role, to cover the smallest-role rows of issue #170?

# Check a Keyring delivery before import

Start in an empty folder on a staging machine. Keep the delivery outside the client network until every check passes. Use agency-approved Python 3.11 or later, GitHub CLI (tested with 2.105.0), and a reviewed copy of [verify.py](../../tools/release/verify.py). Set `TRUST` to the absolute path of a separate protected folder containing that script. Never run a checker supplied inside the delivery.

## Stage the files

Obtain the successful [release workflow](../../.github/workflows/release.yml) run number, full commit, version and intended delivery type from the change approver. Use a trusted connected machine to refresh the [GitHub trust roots](https://docs.github.com/en/actions/how-tos/secure-your-work/use-artifact-attestations/verify-attestations-offline) before each intake. Keep them on the approved tools channel. An old snapshot cannot tell you about later revocations.

These values reproduce the [1 January 2027 UTC rehearsal](https://github.com/jusso-dev/keyring/actions/runs/53172456108) while its artifact is retained. For a release replace all three with the approved values.

```sh
RUN=53172456108
COMMIT=a58d1a1482fd6f3dceffae075fee29c49b07ad00
VERSION=1.0.0
gh run view "$RUN" --repo jusso-dev/keyring --json conclusion,event,headBranch,headSha,workflowName,url
```

Expect `success`, the approved `headSha` and `Release image`. For this rehearsal, expect `workflow_dispatch` and `feat/release-evidence` in `headBranch`. For a release, require `push` and the approved tag (for example, `v1.2.3` for version `1.2.3`). The offline verifier checks the full source ref separately.

Open the returned `url` and read the **Keyring** job summary. For a registry deployment, require `Published ghcr.io/jusso-dev/keyring@sha256:…` and record the full digest for the offline check. For an archive or rehearsal, expect `Archive only. Nothing published.` Stop on a missing summary or any mismatch.

```sh
gh attestation trusted-root > "$TRUST/trusted.jsonl"
test -s "$TRUST/trusted.jsonl"
gh run download "$RUN" --repo jusso-dev/keyring --name keyring-evidence --dir delivery
```

Each command must exit zero. Expect a nonempty root and six files in `delivery`, seven for a published image. If the artifact expired, obtain the complete retained copy from the release custodian. Transfer the tools and trust roots independently of `delivery`. Carry the approved values across too.

## Check offline

Disconnect. Use the same variables and the directory containing `delivery`. Run exactly one mode. For the rehearsal use

```sh
python3 -I "$TRUST/verify.py" delivery --root "$TRUST/trusted.jsonl" \
  --commit "$COMMIT" --version "$VERSION" --dry-run-ref refs/heads/feat/release-evidence
```

Expect `PASS files and provenance` with `1.0.0-dryrun.a58d1a1` and the full commit, then `DRY RUN ONLY. No release or registry proof.` Never deploy a rehearsal.

For a tagged archive use

```sh
python3 -I "$TRUST/verify.py" delivery --root "$TRUST/trusted.jsonl" \
  --commit "$COMMIT" --version "$VERSION" --archive
```

Expect `PASS files and provenance` with the approved version and commit, then `ARCHIVE ONLY`. Accept only the verified `keyring-image.tar`. Recheck the same files after transfer and before import.

For a published image use

```sh
python3 -I "$TRUST/verify.py" delivery --root "$TRUST/trusted.jsonl" \
  --commit "$COMMIT" --version "$VERSION" --registry
```

Require both `PASS files and provenance` and `PASS registry subject`. Compare the printed `ghcr.io/jusso-dev/keyring@sha256:…` with the approved digest. Deploy only by that digest. A mirror must preserve it. Save the verified files, approval and output with the change.

**Stop on any error or missing success line.** Quarantine the delivery. Obtain a fresh copy or resolve the approval or trust issue. Never regenerate hashes or switch to a weaker mode to get a pass.

| Input | Expected refusal |
| --- | --- |
| One byte changed or two files swapped | `STOP: SHA-256 mismatch` naming the file |
| Checksum row deleted or repeated | `STOP: missing, repeated or unexpected checksum entries` |
| Inventory from another version | Hash mismatch, or `wrong inventory version` if signed into an inconsistent build |
| Rewritten list or another repository's proof | `GitHub proof failed for jusso-dev/keyring` |
| Archive supplied for a registry install | Missing `registry.sigstore.json` |

## What the proofs cover

- `files.sigstore.json` authenticates `SHA256SUMS` and each listed file by name and digest against GitHub's hosted `jusso-dev/keyring/.github/workflows/release.yml`, approved commit and ref. The summary gives separate SHA-256 values for the list and proof envelope.
- `build.json` has no standalone signature. The file proof binds its UTC time, tools, pinned base images, source and output hashes to the archive and both CycloneDX inventories. `keyring-sbom.cdx.json` covers the container. `keyring-crates.cdx.json` covers Rust runtime dependencies for the musl target. Review both against agency policy.
- Only `registry.sigstore.json` covers the registry subject. The verifier hashes the exact OCI index bytes from the archive without contacting a registry. A file digest alone cannot authenticate that subject. Neither proof signs the executable separately or covers local rebuilds, deployment templates or other CI artifacts.

"""Verify Keyring delivery files in place. No registry access, imports or extraction."""
import argparse
from datetime import datetime
import hashlib
import json
from pathlib import Path
import re
import subprocess
import sys
import tarfile
import tempfile

TOOLS = ("rust", "buildx", "docker", "skopeo", "syft", "cargo-cyclonedx")
REPO = "jusso-dev/keyring"
IMAGE = "ghcr.io/" + REPO
ARCHIVE = "keyring-image.tar"
BOMS = ("keyring-sbom.cdx.json", "keyring-crates.cdx.json")
PAYLOAD = (ARCHIVE, *BOMS)
RECORD = "build.json"
SUMS = "SHA256SUMS"
PROOF = "files.sigstore.json"
REGISTRY_PROOF = "registry.sigstore.json"


def require(ok, message):
    if not ok:
        raise ValueError(message)


def files(published):
    return (*PAYLOAD, RECORD, *((REGISTRY_PROOF,) if published else ()))


def hashes(folder, names):
    result = {}
    for name in names:
        with (folder / name).open("rb") as stream:
            result[name] = hashlib.file_digest(stream, "sha256").hexdigest()
    return result


def checksums(folder, names):
    return "".join(f"{digest}  {name}\n" for name, digest in hashes(folder, names).items())


def image_index(path, commit, version):
    """Return the exact OCI index bytes. Never unpack or execute the image."""
    with tarfile.open(path, "r:") as archive:
        def read(name):
            member = archive.getmember(name)
            require(member.isfile() and member.size <= 4 * 1024 * 1024,
                    f"invalid OCI metadata: {name}")
            return archive.extractfile(member).read()

        def blob(desc):
            digest = desc["digest"]
            require(re.fullmatch(r"sha256:[0-9a-f]{64}", digest), "invalid OCI digest")
            data = read("blobs/sha256/" + digest[7:])
            require(len(data) == desc["size"] and hashlib.sha256(data).hexdigest() == digest[7:],
                    f"OCI digest mismatch: {digest}")
            return data

        root, = json.loads(read("index.json"))["manifests"]
        index = blob(root)
        # BuildKit includes additional, non-runnable attestation manifests.
        image, = (m for m in json.loads(index)["manifests"]
                  if m.get("platform", {}).get("os") != "unknown")
        config = json.loads(blob(json.loads(blob(image))["config"]))
        require((config["os"], config["architecture"]) == ("linux", "amd64"),
                "unexpected image platform")
        labels = config["config"]["Labels"]
        require(labels["org.opencontainers.image.revision"] == commit, "wrong image commit")
        require(labels["org.opencontainers.image.version"] == version, "wrong image version")
        return root["digest"], index


def github(path, bundle, root, commit, ref):
    cmd = ["gh", "attestation", "verify", str(path.resolve()),
           "--repo", REPO, "--signer-workflow", REPO + "/.github/workflows/release.yml",
           "--source-digest", commit, "--source-ref", ref, "--deny-self-hosted-runners",
           "--bundle", str(bundle.resolve()), "--custom-trusted-root", str(root.resolve()),
           "--predicate-type", "https://slsa.dev/provenance/v1", "--format", "json"]
    result = subprocess.run(cmd, capture_output=True, timeout=90)
    require(result.returncode == 0,
            f"{bundle.name}: GitHub proof failed for {REPO} release.yml at {ref} {commit}. "
            "Check the trusted root, repository, workflow, commit, ref and file digest.")
    return json.loads(result.stdout)


def subjects(results, expected):
    result, = results
    entries = result["verificationResult"]["statement"]["subject"]
    actual = {s["name"]: s["digest"]["sha256"] for s in entries}
    require(len(entries) == len(actual) and actual == expected,
            "verified provenance subjects differ from delivery names or SHA-256 digests")


def check(folder, root, commit, version, ref, published):
    names = files(published)
    expected = {*names, SUMS, PROOF}
    found = {p.name for p in folder.iterdir()}
    require(not expected - found, f"missing files: {sorted(expected - found)}")
    require(not found - expected, f"unexpected files: {sorted(found - expected)}")
    for name in expected:
        path = folder / name
        require(not path.is_symlink() and path.is_file(), f"expected regular file: {name}")

    # Names come from the policy, never from a supplied checksum line.
    lines = (folder / SUMS).read_bytes().splitlines()
    require([line[66:] for line in lines] == [name.encode() for name in names],
            "missing, repeated or unexpected checksum entries")
    digests = hashes(folder, [*names, SUMS])
    for name, line in zip(names, lines):
        require(line == f"{digests[name]}  {name}".encode(), f"SHA-256 mismatch: {name}")

    # Verify the signed list and every named subject before interpreting payloads.
    subjects(github(folder / SUMS, folder / PROOF, root, commit, ref), digests)
    record = json.loads((folder / RECORD).read_bytes())
    for k, value in [("repository", REPO), ("commit", commit), ("version", version),
                     ("ref", ref), ("published", published)]:
        require(record[k] == value, f"build record disagrees with approved {k}")
    require(all(record["tools"].get(tool) for tool in TOOLS), "build record lacks tool versions")
    require(len(record["baseImages"]) == 2 and all(
        re.fullmatch(r"\S+@sha256:[0-9a-f]{64}", base) for base in record["baseImages"]),
        "build record lacks pinned builder and runtime")
    try:
        recorded = datetime.fromisoformat(record["recorded"])
    except ValueError as error:
        raise ValueError("invalid build record time") from error
    require(recorded.tzinfo is not None, "build record time lacks offset")
    require(record["files"] == {n: digests[n] for n in PAYLOAD}, "build output hashes differ")
    digest, index = image_index(folder / ARCHIVE, commit, version)
    require(record["image"] == digest, "build record has wrong OCI digest")
    for name in BOMS:
        bom = json.loads((folder / name).read_bytes())
        require(bom["bomFormat"] == "CycloneDX" and bom["specVersion"] and bom["components"],
                f"empty or invalid CycloneDX inventory: {name}")
        component = bom["metadata"]["component"]
        kind = "container" if name == BOMS[0] else "application"
        require(component["name"] == "keyring" and component["type"] == kind,
                f"wrong inventory subject: {name}")
        # The compiled crate retains its Cargo version even in a rehearsal.
        want = version if name == BOMS[0] else version.split("-dryrun.")[0]
        require(component["version"] == want, f"wrong inventory version: {name}")
    if published:
        # gh's oci:// mode would contact the registry. Verify the exact same
        # digest using the raw bytes from the archive and enforce the OCI name.
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "index.json"
            path.write_bytes(index)
            subjects(github(path, folder / REGISTRY_PROOF, root, commit, ref),
                     {IMAGE: digest[7:]})
    return digest


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("folder", type=Path)
    parser.add_argument("--root", required=True, type=Path)
    parser.add_argument("--commit", required=True)
    parser.add_argument("--version", required=True, help="Cargo version, e.g. 1.0.0")
    mode = parser.add_mutually_exclusive_group(required=True)
    mode.add_argument("--archive", action="store_true")
    mode.add_argument("--registry", action="store_true")
    mode.add_argument("--dry-run-ref", metavar="REF")
    args = parser.parse_args()
    require(re.fullmatch("[0-9a-f]{40}", args.commit), "expected full commit SHA")
    require(re.fullmatch(r"[0-9]+\.[0-9]+\.[0-9]+", args.version), "expected X.Y.Z")
    version = args.version
    ref = "refs/tags/v" + version
    if args.dry_run_ref is not None:
        ref = args.dry_run_ref
        require(ref.startswith(("refs/heads/", "refs/tags/")), "expected a full dry-run ref")
        version += "-dryrun." + args.commit[:7]
    digest = check(args.folder, args.root, args.commit, version, ref, args.registry)
    print(f"PASS files and provenance: {REPO} {version} {args.commit}")
    if args.registry:
        print(f"PASS registry subject: {IMAGE}@{digest}")
    elif args.dry_run_ref:
        print("DRY RUN ONLY. No release or registry proof.")
    else:
        print("ARCHIVE ONLY. No registry proof.")


if __name__ == "__main__":
    try:
        main()
    except (OSError, ValueError, KeyError, AttributeError, TypeError, tarfile.TarError,
            subprocess.SubprocessError) as error:
        sys.exit(f"STOP: {error}")

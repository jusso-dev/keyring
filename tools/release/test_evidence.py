"""Synthetic packages exercise file and subject checks, without a registry or signing key."""
import hashlib
import io
import json
from pathlib import Path
import tarfile
import tempfile
import unittest
from unittest import mock

import verify

COMMIT = "a" * 40
VERSION = "1.2.3"


def add(tar, name, data):
    info = tarfile.TarInfo(name)
    info.size = len(data)
    tar.addfile(info, io.BytesIO(data))


def blob(tar, doc):
    data = json.dumps(doc).encode()
    digest = hashlib.sha256(data).hexdigest()
    add(tar, "blobs/sha256/" + digest, data)
    return {"digest": "sha256:" + digest, "size": len(data)}


class Evidence(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.folder = Path(tmp.name)
        with tarfile.open(self.folder / verify.ARCHIVE, "w") as tar:
            config = blob(tar, {"architecture": "amd64", "os": "linux", "config": {"Labels": {
                "org.opencontainers.image.version": VERSION,
                "org.opencontainers.image.revision": COMMIT,
            }}})
            manifest = blob(tar, {"config": config})
            manifest["platform"] = {"architecture": "amd64", "os": "linux"}
            index = blob(tar, {"manifests": [manifest]})
            add(tar, "index.json", json.dumps({"manifests": [index]}).encode())
        self.digest = index["digest"]
        for name in verify.BOMS:
            self.write(name, {"bomFormat": "CycloneDX", "specVersion": "1.5", "metadata": {
                "component": {"name": "keyring", "version": VERSION,
                              "type": "container" if name == verify.BOMS[0] else "application"}},
                "components": [{"name": "example", "type": "library"}]})
        self.write(verify.PROOF, {})
        self.make_record()
        self.checksums()

    def write(self, name, doc):
        (self.folder / name).write_text(json.dumps(doc))

    def make_record(self, published=False):
        self.write(verify.RECORD, {
            "repository": "jusso-dev/keyring", "commit": COMMIT, "version": VERSION,
            "ref": "refs/tags/v" + VERSION, "published": published,
            "recorded": "2026-12-30T04:42:00+00:00",
            "baseImages": ["rust@sha256:" + "a"*64, "runtime@sha256:" + "b"*64],
            "tools": {name: "1" for name in verify.TOOLS},
            "image": self.digest, "files": verify.hashes(self.folder, verify.PAYLOAD),
        })

    def checksums(self, published=False):
        self.files = verify.files(published)
        (self.folder / verify.SUMS).write_text(verify.checksums(self.folder, self.files))

    def check(self, published=False):
        # Only the external gh process is stubbed. The workflow also runs
        # the real verifier on its own evidence before upload.
        def result(path, *_):
            subjects = ({verify.IMAGE: self.digest[7:]} if path.name != verify.SUMS else
                        verify.hashes(self.folder, [*self.files, verify.SUMS]))
            return [{"verificationResult": {"statement": {"subject": [
                {"name": k, "digest": {"sha256": v}} for k, v in subjects.items()]}}}]
        with mock.patch.object(verify, "github", side_effect=result) as gh:
            verify.check(self.folder, Path("trusted.jsonl"), COMMIT, VERSION,
                         "refs/tags/v" + VERSION, published)
            self.assertEqual(gh.call_count, 2 if published else 1)

    def test_archive_and_registry_need_different_subjects(self):
        self.check()
        self.write(verify.REGISTRY_PROOF, {})
        self.make_record(True)
        self.checksums(True)
        self.check(True)
        (self.folder / verify.REGISTRY_PROOF).unlink()
        with self.assertRaisesRegex(ValueError, "missing"):
            self.check(True)

    def test_incomplete_build_record(self):
        for field, invalid in [("recorded", "today"), ("baseImages", ["latest"]),
                               ("tools", {}), ("image", "sha256:" + "c" * 64)]:
            self.make_record()
            record = json.loads((self.folder / verify.RECORD).read_text())
            self.write(verify.RECORD, {**record, field: invalid})
            self.checksums()
            with self.assertRaisesRegex(ValueError, "build record"):
                self.check()

    def test_missing_or_unrelated_subject(self):
        for wrong in ({}, {"keyring-image.tar": "a"*64}, {verify.IMAGE: "b"*64}):
            subjects = [{"name": k, "digest": {"sha256": v}} for k, v in wrong.items()]
            with self.assertRaisesRegex(ValueError, "subjects"):
                verify.subjects([{"verificationResult": {"statement": {"subject": subjects}}}],
                                {verify.IMAGE: "a"*64})

    def test_changed_byte(self):
        path = self.folder / verify.ARCHIVE
        path.write_bytes(b"X" + path.read_bytes()[1:])
        with self.assertRaisesRegex(ValueError, "SHA-256 mismatch.*tar"):
            self.check()

    def test_swapped_files(self):
        a, b = self.folder / verify.RECORD, self.folder / verify.BOMS[0]
        old = a.read_bytes()
        a.write_bytes(b.read_bytes())
        b.write_bytes(old)
        with self.assertRaisesRegex(ValueError, "SHA-256 mismatch"):
            self.check()

    def test_missing_or_duplicate_entry(self):
        path = self.folder / verify.SUMS
        lines = path.read_text().splitlines(True)
        for contents in (lines[1:], lines + lines[:1], lines[:1] + lines[0:1] + lines[2:]):
            path.write_text("".join(contents))
            with self.assertRaisesRegex(ValueError, "checksum entries"):
                self.check()

    def test_other_inventory_version_even_if_rehashed(self):
        for name in verify.BOMS:
            path = self.folder / name
            original = path.read_text()
            path.write_text(original.replace(VERSION, "0.9.0"))
            self.make_record()
            self.checksums()
            with self.assertRaisesRegex(ValueError, "inventory version"):
                self.check()
            path.write_text(original)

    def test_swapped_inventory_roles_even_if_rehashed(self):
        image, crates = (self.folder / name for name in verify.BOMS)
        old = image.read_bytes()
        image.write_bytes(crates.read_bytes())
        crates.write_bytes(old)
        self.make_record()
        self.checksums()
        with self.assertRaisesRegex(ValueError, "inventory subject"):
            self.check()

    def test_wrong_repo_fails_even_with_matching_subjects(self):
        with mock.patch("subprocess.run") as run:
            run.return_value.returncode = 1
            with self.assertRaisesRegex(ValueError, "jusso-dev/keyring"):
                verify.check(self.folder, Path("trusted.jsonl"), COMMIT, VERSION,
                             "refs/tags/v" + VERSION, False)
            cmd = run.call_args.args[0]
            for flag, value in [("--repo", "jusso-dev/keyring"),
                                ("--signer-workflow", "jusso-dev/keyring/.github/workflows/release.yml"),
                                ("--source-digest", COMMIT), ("--source-ref", "refs/tags/v1.2.3")]:
                self.assertEqual(cmd[cmd.index(flag) + 1], value)

    def test_extra_files_and_links_fail(self):
        extra = self.folder / "other"
        extra.touch()
        with self.assertRaisesRegex(ValueError, "unexpected"):
            self.check()
        path = self.folder / verify.PROOF
        path.unlink()
        extra.unlink()
        path.symlink_to(verify.SUMS)
        with self.assertRaisesRegex(ValueError, "regular"):
            self.check()


if __name__ == "__main__":
    unittest.main()

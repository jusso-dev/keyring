"""Write the build record and checksums on the release runner."""
from datetime import datetime, timezone
import json
import os
from pathlib import Path
import re
import subprocess
import tomllib

import verify


def version(*cmd):
    return subprocess.check_output(cmd, text=True).strip()


def main():
    env = os.environ
    folder = Path("evidence")
    published = env["PUBLISH"] == "true"
    digest, _ = verify.image_index(folder / verify.ARCHIVE, env["GITHUB_SHA"], env["VERSION"])
    verify.require(digest == env["EXPECTED_DIGEST"], "archive differs from BuildKit output")
    image_bom = json.loads((folder / verify.BOMS[0]).read_bytes())
    syft, = (t["version"] for t in image_bom["metadata"]["tools"]["components"]
             if t["name"] == "syft")
    record = {
        "repository": env["GITHUB_REPOSITORY"],
        "ref": env["GITHUB_REF"],
        "commit": env["GITHUB_SHA"],
        "version": env["VERSION"],
        "recorded": datetime.now(timezone.utc).isoformat(timespec="seconds"),
        "run": (f'{env["GITHUB_SERVER_URL"]}/{env["GITHUB_REPOSITORY"]}/actions/runs/'
                f'{env["GITHUB_RUN_ID"]}/attempts/{env["GITHUB_RUN_ATTEMPT"]}'),
        "baseImages": re.findall(r"^FROM (\S+)", Path("Dockerfile").read_text(), re.M),
        "tools": {
            "rust": tomllib.loads(Path("rust-toolchain.toml").read_text())["toolchain"]["channel"],
            "buildx": version("docker", "buildx", "version"),
            "docker": version("docker", "version", "--format", "{{.Server.Version}}"),
            "skopeo": version("skopeo", "--version"),
            "syft": syft,
            "cargo-cyclonedx": version("cargo", "cyclonedx", "--version"),
        },
        "image": digest,
        "published": published,
        "files": verify.hashes(folder, verify.PAYLOAD),
    }
    (folder / verify.RECORD).write_text(json.dumps(record, indent=2) + "\n")
    (folder / verify.SUMS).write_text(verify.checksums(folder, verify.files(published)))


if __name__ == "__main__":
    main()

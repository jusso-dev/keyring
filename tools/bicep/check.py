#!/usr/bin/env python3
"""Check what the deployment templates in infra refuse, and what they make.

A build says only that a template is well formed. This gives each template
real settings and has `bicep snapshot` work it out on this machine: nothing
is deployed, and there is no sign-in. Every rule must refuse what it is for,
a rule that nothing here breaks is an error, and the safe setups must come
out safe. The same rules of the Terraform stacks are tested by
infra/terraform/stacks/*/tests.

Needs Bicep 0.49 or later, where the Azure CLI installs it or on the PATH.
No third-party Python.
"""

from __future__ import annotations

import base64
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from typing import Any, Callable

INFRA = Path(__file__).resolve().parents[2] / "infra"
ID = "00000000-0000-0000-0000-000000000001"
NETWORK = f"/subscriptions/{ID}/resourceGroups/rg/providers/Microsoft.Network/virtualNetworks/v"
SUBNET = f"{NETWORK}/subnets/app"
ENDPOINTS = f"{NETWORK}/subnets/endpoints"

Params = dict[str, Any]
Resources = list[dict[str, Any]]

EVERYWHERE: Params = {
    "name": "keyring",
    "clientId": ID,
    "appBaseUrl": "https://keyring.example",
    "configVaultName": "kv-keyring-config",
}
WEB = EVERYWHERE | {"image": "keyring:1.0.0", "allowedIpRanges": ["203.0.113.0/24"]}
BASE: dict[str, Params] = {
    "app-service": WEB,
    "container-apps": WEB,
    "vm": EVERYWHERE
    | {
        "subnetId": SUBNET,
        "allowedProxySourcePrefix": "10.0.1.0/24",
        "sshPublicKey": "ssh-rsa AAAA",
    },
}

NOTIFY = {
    "notifyTypes": "health",
    "notifyAdmins": "ops@example.com",
    "notifyAllowedDomains": "example.com",
    "notifyRatePerHour": 5,
    "notifyBurstThreshold": 5,
    "notifyAuditRecipients": True,
    "notifyOwnerOnRead": True,
}
# Not one address range /16 or narrower: too wide, two in one, IPv6, a
# service tag, no width.
BAD_RANGES = [
    "0.0.0.0/0",
    "10.0.0.0/15",
    "0.0.0.0/1,203.0.113.0/24",
    "2001:db8::/32",
    "AzureCloud",
    "203.0.113.7",
]

# What breaks a rule, and the start of what the rule then says.
SHARED: list[tuple[Params, str]] = [
    ({"protectiveMarking": "unknown"}, "Error BCP033"),
    ({"sessionIdleMinutes": 721}, "sessionIdleMinutes must not exceed"),
    ({"name": "kr"}, "is too short to assign"),
    ({"name": "keyring-for-everyone"}, "is too long to assign"),
    ({"auditRequired": True}, "auditRequired needs"),
    ({"auditMinimise": True}, "auditRequired needs"),
    ({"reasonTicketPattern": "INC[0-9]{7}"}, "reasonTicketPattern needs"),
    ({"auditTotalRetentionInDays": 364}, "auditTotalRetentionInDays must be"),
    ({"auditTotalRetentionInDays": 2555}, "auditTotalRetentionInDays must be"),
    ({"reasonTicketPattern": "INC[0-9]{7}", "requireReason": "off"}, "reasonTicketPattern needs"),
    ({"clientSecretExpires": "2027-05-17", "useFederatedCredential": True}, "clientSecretExpires is only"),
    ({"notifyDomain": "AzureManaged", "notifyTypes": "health, Expiry"}, "expiry in notifyTypes"),
    ({"notifyDomain": "https://example.com/x"}, "notifyDomain must be"),
    ({"configVaultPrivateEndpointSubnetId": ENDPOINTS}, "configVaultPrivateEndpointSubnetId needs"),
    *[({k: v}, "The other notify settings") for k, v in NOTIFY.items()],
]
OPEN = "Keyring must not be reachable from the whole internet"
WEB_ONLY: list[tuple[Params, str]] = [
    ({"allowedIpRanges": []}, OPEN),
    *[({"allowedIpRanges": ["198.51.100.0/24", r]}, OPEN) for r in BAD_RANGES],
    ({"replicas": 2}, "Multiple replicas require"),
]
REFUSED: dict[str, list[tuple[Params, str]]] = {
    "app-service": SHARED + WEB_ONLY,
    "container-apps": SHARED
    + WEB_ONLY
    + [
        ({"ingress": "internal", "allowedIpRanges": []}, "Internal ingress needs"),
        ({"privateDnsVnetId": NETWORK}, "privateDnsVnetId is only"),
        ({"zoneRedundant": True}, "zoneRedundant requires"),
    ],
    "vm": SHARED
    + [({"allowedProxySourcePrefix": r}, "allowedProxySourcePrefix must be") for r in BAD_RANGES]
    + [
        ({"vmSize": "Standard_DC2as_v5"}, "vmSize "),
        ({"vmSize": "Standard_D2as_v5", "securityType": "ConfidentialVM"}, "vmSize "),
    ],
}


def one(resources: Resources, kind: str) -> dict[str, Any]:
    (found,) = [r["properties"] for r in resources if r["type"].lower() == kind.lower()]
    return found


def kinds(resources: Resources) -> list[str]:
    return [r["type"].lower() for r in resources]


def site(resources: Resources) -> dict[str, Any]:
    app = one(resources, "Microsoft.Web/sites")
    config = app["siteConfig"]
    # Whatever isn't on the list is refused, at the deployment site too.
    assert app["httpsOnly"] is True
    assert config["ipSecurityRestrictionsDefaultAction"] == "Deny"
    assert config["scmIpSecurityRestrictionsDefaultAction"] == "Deny"
    assert config["scmIpSecurityRestrictionsUseMain"] is True
    return app


def app_service_ranges(resources: Resources) -> None:
    app = site(resources)
    assert app["publicNetworkAccess"] == "Enabled"
    rules = [(r["ipAddress"], r["action"]) for r in app["siteConfig"]["ipSecurityRestrictions"]]
    assert rules == [("203.0.113.0/24", "Allow"), ("10.1.0.0/16", "Allow")]


def app_service_private(resources: Resources) -> None:
    assert site(resources)["publicNetworkAccess"] == "Disabled"
    assert "microsoft.network/privateendpoints" in kinds(resources)


def container_apps_ranges(resources: Resources) -> None:
    ingress = one(resources, "Microsoft.App/containerApps")["configuration"]["ingress"]
    rules = [(r["ipAddressRange"], r["action"]) for r in ingress["ipSecurityRestrictions"]]
    assert rules == [("203.0.113.0/24", "Allow"), ("10.1.0.0/16", "Allow")]
    assert ingress["allowInsecure"] is False


def container_apps_internal(resources: Resources) -> None:
    network = one(resources, "Microsoft.App/managedEnvironments")["vnetConfiguration"]
    assert network["internal"] is True


def sticky(resources: Resources) -> None:
    app = one(resources, "Microsoft.App/containerApps")
    assert app["configuration"]["ingress"]["stickySessions"]["affinity"] == "sticky"


def vm_proxy_only(resources: Resources) -> None:
    rules = one(resources, "Microsoft.Network/networkSecurityGroups")["securityRules"]
    allowed = {
        (p["sourceAddressPrefix"], p["destinationPortRange"])
        for p in (r["properties"] for r in rules)
        if p["access"] == "Allow"
    }
    assert allowed == {("10.0.1.0/24", "3000"), ("AzureLoadBalancer", "3000")}
    last = max(rules, key=lambda r: r["properties"]["priority"])["properties"]
    assert (last["access"], last["sourceAddressPrefix"], last["destinationPortRange"]) == ("Deny", "*", "*")
    assert "microsoft.network/publicipaddresses" not in kinds(resources)


def vm_confidential(resources: Resources) -> None:
    vm = one(resources, "Microsoft.Compute/virtualMachines")
    assert vm["securityProfile"]["securityType"] == "ConfidentialVM"
    assert vm["hardwareProfile"]["vmSize"].startswith("Standard_DC")


MARKED: Params = {"protectiveMarking": "OFFICIAL: Sensitive"}
EMERGENCY: Params = {"emergencyAccountOid": "eeeeeeee-0000-0000-0000-000000000001"}


def env_matches(resources: Resources, key: str, value: str) -> None:
    if "microsoft.compute/virtualmachines" in kinds(resources):
        # Snapshot can leave base64() unevaluated around module references.
        data = one(resources, "Microsoft.Compute/virtualMachines")["osProfile"]["customData"]
        if data.startswith("["):
            assert re.search(rf"(?:^|['\n][ \t]*){re.escape(f'{key}={value}')}(?:['\r\n]|$)", data)
        else:
            decoded = base64.b64decode(data, validate=True).decode()
            assert any(line.strip() == f"{key}={value}" for line in decoded.splitlines())
        return
    if "microsoft.web/sites" in kinds(resources):
        env = site(resources)["siteConfig"]["appSettings"]
    else:
        env = one(resources, "Microsoft.App/containerApps")["template"]["containers"][0]["env"]
    assert [e["value"] for e in env if e["name"] == key] == [value]


def marking(resources: Resources) -> None:
    env_matches(resources, "KEYRING_PROTECTIVE_MARKING", MARKED["protectiveMarking"])


def emergency_oid(resources: Resources) -> None:
    env_matches(resources, "KEYRING_EMERGENCY_ACCOUNT_OID", EMERGENCY["emergencyAccountOid"])


TWO_RANGES: Params = {"allowedIpRanges": ["203.0.113.0/24", "10.1.0.0/16"]}
TAKEN: dict[str, list[tuple[Params, Callable[[Resources], None]]]] = {
    "app-service": [
        (MARKED, marking),
        (EMERGENCY, emergency_oid),
        (TWO_RANGES, app_service_ranges),
        ({"allowedIpRanges": [], "inboundPrivateEndpointSubnetId": ENDPOINTS}, app_service_private),
    ],
    "container-apps": [
        (MARKED, marking),
        (EMERGENCY, emergency_oid),
        (TWO_RANGES, container_apps_ranges),
        (
            {"allowedIpRanges": [], "ingress": "internal", "infrastructureSubnetId": SUBNET},
            container_apps_internal,
        ),
        ({"replicas": 2, "writeLockAccount": "keyringlocks"}, sticky),
    ],
    "vm": [
        (MARKED, marking),
        (EMERGENCY, emergency_oid),
        ({}, vm_proxy_only),
        ({"securityType": "ConfidentialVM"}, vm_confidential),
    ],
}


def literal(value: Any) -> str:
    if isinstance(value, str):
        return "'" + value.replace("\\", "\\\\").replace("'", "\\'") + "'"
    if isinstance(value, list):
        return "[" + ", ".join(literal(v) for v in value) + "]"
    return json.dumps(value)


def find_bicep() -> str:
    # The Azure CLI's own first: CI pins that one, and runners have another.
    beside_the_cli = Path.home() / ".azure" / "bin" / "bicep"
    found = str(beside_the_cli) if beside_the_cli.exists() else shutil.which("bicep")
    return found or sys.exit("Bicep isn't installed. `az bicep install` gets it.")


def snapshot(bicep: str, infra: Path, template: str, params: Params, tag: str) -> tuple[Resources | None, str]:
    """What the template makes of `params`, or None and what it said."""
    file = infra / template / f"{tag}.bicepparam"
    lines = [f"param {k} = {literal(v)}" for k, v in (BASE[template] | params).items()]
    file.write_text("\n".join(["using './main.bicep'", *lines]) + "\n")
    place = ["--subscription-id", ID, "--tenant-id", ID, "--resource-group", "rg", "--location", "australiaeast"]
    run = subprocess.run(
        [bicep, "snapshot", str(file), "--mode", "overwrite", *place],
        capture_output=True,
        text=True,
        timeout=120,
    )
    out = file.with_suffix(".snapshot.json")
    said = run.stdout + run.stderr
    return (json.loads(out.read_text())["predictedResources"], said) if out.exists() else (None, said)


def rules_in(infra: Path, template: str) -> list[str]:
    """The start of what each rule of a template says, up to anything worked out."""
    modules = re.findall(r"'\.\./modules/([\w-]+\.bicep)'", (infra / template / "main.bicep").read_text())
    files = [infra / template / "main.bicep", *(infra / "modules" / m for m in sorted(set(modules)))]
    said = [m for f in files for m in re.findall(r"\bfail\('((?:[^'\\]|\\.)*)'\)", f.read_text())]
    return [s.replace("\\'", "'").split("${")[0] for s in said]


def main() -> int:
    bicep = find_bicep()
    problems: list[str] = []
    with tempfile.TemporaryDirectory() as tmp:
        infra = Path(shutil.copytree(INFRA, Path(tmp) / "infra", ignore=shutil.ignore_patterns("terraform")))

        def check(job: tuple[int, str, Params, Any]) -> str | None:
            n, template, params, want = job
            made, said = snapshot(bicep, infra, template, params, f"check-{n}")
            what = f"{template} with {json.dumps(params)}"
            if isinstance(want, str):
                if made is not None:
                    return f"{what}: should be refused ({want}...)"
                return None if want in said else f"{what}: refused, but not by its rule: {said.strip()[-300:]}"
            if made is None:
                return f"{what}: should be taken: {said.strip()[-300:]}"
            try:
                want(made)
            except (AssertionError, KeyError, ValueError) as e:
                return f"{what}: {want.__name__} doesn't hold: {e!r}"
            return None

        pairs = [(t, p, w) for t in BASE for p, w in [*REFUSED[t], *TAKEN[t]]]
        jobs = [(n, *pair) for n, pair in enumerate(pairs)]
        with ThreadPoolExecutor(os.cpu_count()) as pool:
            problems += [p for p in pool.map(check, jobs) if p]
        for template in BASE:
            for rule in rules_in(infra, template):
                if not any(rule.startswith(said) or said.startswith(rule) for _, said in REFUSED[template]):
                    problems.append(f"{template}: nothing here breaks the rule: {rule}")
    for p in problems:
        print(f"ERROR: {p}")
    if not problems:
        print(f"OK: {len(jobs)} setups were refused or made as they should be, and every rule was broken once.")
    return 1 if problems else 0


if __name__ == "__main__":
    sys.exit(main())

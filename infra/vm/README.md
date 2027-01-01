# Keyring on Azure Virtual Machines (Trusted Launch & Confidential VM)

This directory packages Keyring for organisations that require VM-based hosting (Azure Compute Gallery golden images, VNet-only air-gapped estates, Azure Marketplace VM offers). It can also deploy an **Azure Confidential VM**, whose AMD SEV-SNP encrypted memory protects in-memory OBO sessions from host-level inspection, from an image of your own (see [Confidential VMs](#confidential-vms)).

## Contents

| Path | Purpose |
| --- | --- |
| `main.bicep` | Enterprise Azure VM deployment template (Trusted Launch or Confidential VM, private VNet NIC with no public IP, locked-down NSG, config Key Vault, user-assigned managed identity, optional audit sink & ACS email) |
| `main.example.bicepparam` | Example Bicep parameters |
| `packer/keyring.pkr.hcl` | Packer template that bakes a hardened Azure Linux 3.0 Gen2 image into an Azure Compute Gallery |
| `packer/keyring.pkrvars.hcl.example` | Example Packer variables |
| `systemd/keyring.service` | Hardened `systemd` unit (unprivileged `keyring` user, `ProtectSystem=strict`, `MemoryDenyWriteExecute=true`, zero Linux capabilities) |
| `scripts/fetch-config-secrets.sh` | `ExecStartPre` helper that fetches `session-secret` (and `entra-client-secret` when not using federated credentials) from the config vault via IMDS into RAM-only tmpfs (`/run/keyring/secrets.env`), never writing secrets to disk |
| `cloud-init.yaml` | Standalone cloud-init reference |

## How Managed Identity Works on a VM

On App Service and Container Apps, Azure injects `IDENTITY_ENDPOINT` and `IDENTITY_HEADER`. On an Azure VM, Keyring uses the Instance Metadata Service (IMDS) by setting:

```env
KEYRING_MANAGED_IDENTITY_MODE=imds
KEYRING_MANAGED_IDENTITY_CLIENT_ID=<user-assigned-identity-client-id>
```

Keyring then calls `http://169.254.169.254/metadata/identity/oauth2/token` (`api-version=2018-02-01`, `Metadata: true`) strictly for its own federated client assertion, audit sink ingestion and ACS email. The VM's managed identity holds **zero** roles on any user Key Vault.

## Building an Azure Compute Gallery Image with Packer

1. Extract the static `linux/amd64` `keyring` binary from a verified release image into `packer/`. Use a release later than 1.0.0: that one can't use a VM's managed identity. Until there is one, build the image from `main` (`docker buildx build --platform linux/amd64 -t keyring:main --load .` in the repository) and use `keyring:main` for the image below. The Dockerfile has the compiler for it.

   ```sh
   cid=$(docker create --platform linux/amd64 ghcr.io/jusso-dev/keyring@sha256:<digest>)
   docker cp "$cid:/keyring" infra/vm/packer/keyring-linux-amd64
   docker rm "$cid"
   ```

2. Create a Compute Gallery and Gen2 image definition:

   ```sh
   az sig create -g rg-images --gallery-name sig_keyring -l australiaeast
   az sig image-definition create -g rg-images --gallery-name sig_keyring \
     --gallery-image-definition keyring \
     --publisher Keyring --offer keyring --sku azure-linux-3-gen2 \
     --os-type Linux --os-state Generalized --hyper-v-generation V2 \
     --features SecurityType=TrustedLaunch
   ```

   The template builds on a Trusted Launch VM and captures it, and Azure takes that only into a `TrustedLaunch` definition.

3. Build and publish the image version:

   ```sh
   cd infra/vm/packer
   cp keyring.pkrvars.hcl.example keyring.pkrvars.hcl
   # Edit keyring.pkrvars.hcl: the subscription, gallery, regions and binary.
   packer init .
   packer validate -var-file=keyring.pkrvars.hcl .
   packer build -var-file=keyring.pkrvars.hcl .
   ```

4. Deploy the VM via Bicep (`infra/vm/main.bicep`) or Terraform (`infra/terraform/stacks/vm/`), passing the gallery image version ID (`galleryImageId` or `gallery_image_id`: without it the VM is a stock Azure Linux with no Keyring on it), and put a TLS-terminating Azure Application Gateway or Front Door Private Link in front of port `3000`.

## First run

The deployment makes the config vault, so Keyring's secrets go in after it, and the VM waits for them: `keyring.service` stops in `fetch-config-secrets.sh` until they are there.

1. Give yourself Key Vault Secrets Officer on the new config vault, and set `session-secret` (and `entra-client-secret`, without the federated credential): [deploy.md, step 4](../../docs/deploy.md#4-set-the-secrets).
2. With the managed identity, add the federated credential for it to the app registration: README step 2, option B. The deployment prints the identity's `identityPrincipalId`.
3. Wait. systemd tries again every five seconds, so Keyring starts by itself once they are there and the VM's identity can read them, which can take a few minutes after the deployment. After changing one of them later, restart the VM: `az vm restart -g <rg> -n <name>-vm`.

4. Point the gateway at the `privateIpAddress` the deployment printed, port 3000, with `/healthz` as its probe.

There is no way in over SSH unless you add a rule for it: the network security group lets only the proxy and Azure's load balancer probe reach the VM. To read the service's log:

```sh
az vm run-command invoke -g <rg> -n <name>-vm --command-id RunShellScript \
  --scripts "journalctl -u keyring --no-pager | tail -50"
```

## What has been checked

No VM has been made in Azure from this directory yet. On 26-12-2026 the Packer template's install steps, `keyring.service`, `fetch-config-secrets.sh` and the cloud-init text that `main.bicep` makes were run on Azure Linux 3.0 in a local 64-bit Arm VM, put together from Microsoft's own packages, with no network and stand-ins for the identity service and the config vault:

- the service waited for the vault, trying every five seconds, and started when the secrets could be read. Quotes, `$`, backticks and backslashes in them arrived as they were
- it ran as `keyring` with no capabilities, with `/run/keyring` its own (0700) and the secrets file 0600, and both were gone once it stopped
- port 3000 was open in the system's own firewall, and SSH refused passwords and root
- it restarted in 0.2 seconds, and came back by itself after being killed.

Not checked: `packer build` itself, a real gallery image, Trusted Launch, `waagent -deprovision`, `linux/amd64`, and everything in Azure around the VM.

## Confidential VMs

`securityType` (`security_type`) `ConfidentialVM` needs a size from the DC or EC families, which is the default with it, and those sizes can't run Trusted Launch. The example files set an ordinary size, so take `vmSize` (`vm_size`) out. It also needs an image of your own: Microsoft [doesn't list Azure Linux](https://learn.microsoft.com/azure/confidential-computing/confidential-vm-overview#os-support) among the systems confidential VMs support, and both the stock image and the Packer template here are Azure Linux. Build one on a listed system with the binary, `systemd/keyring.service` and `scripts/fetch-config-secrets.sh`, in a definition with `SecurityType=ConfidentialVM`. This hasn't been tried yet.

## Session limits

The Bicep, Terraform and cloud-init examples sign users out after 15 minutes of inactivity or 720 minutes from sign-in, whichever comes first. Keep an existing parameter file on upgrade. Omitting both settings keeps the previous 60 and 720 minutes and adds no lines to cloud-init.

Only deployment administrators can change [the two limits](../terraform/README.md#session-limits). Cloud-init writes `KEYRING_SESSION_IDLE_MINUTES` and `KEYRING_SESSION_MAX_MINUTES` to `/etc/keyring/keyring.env`, which systemd reads when starting Keyring.

## Changing a setting or the image

Keyring's settings reach the VM as cloud-init `customData`, which Azure reads once, at the first boot, and refuses to change on an existing VM (`PropertyChangeNotAllowed`). The same goes for the image. Sessions are in memory and secrets are in the config vault, so the VM can be replaced. One thing goes with its disk: Keyring's log, audit events included. [Save and verify the journal off the VM](../../docs/assurance/recovery.md#1-protect-the-evidence-before-restart-or-deletion) before replacement. Even with `auditWorkspaceId`, queued events may never reach Log Analytics. If the VM cannot boot, preserve its OS disk or a recoverable snapshot first. Then replace it:

- **Bicep:** delete the VM (`az vm delete -g <rg> -n <name>-vm`; its disk and network interface go with it), then deploy again with the new parameters. The config vault, identity and role assignments stay.
- **Terraform:** `terraform apply` replaces the VM itself.

Everyone is signed out, and Keyring is down until the new VM answers `/healthz`. Then check the gateway in front of it: the new network interface may have another private address.

## Patching

Azure patches neither a VM made from a gallery image nor stock Azure Linux 3 on its own ([support matrix](https://learn.microsoft.com/azure/update-manager/support-matrix-automatic-guest-patching)), so patching means a new image: run the Packer build again, which updates every package first, and replace the VM with it as above. Do it each month, and when Azure Linux or Keyring publishes a security fix.

> **Outbound networking note:** The VM template creates a private-only NIC with no public IP. Because Azure subnets no longer provide default outbound internet access, ensure the target subnet has explicit outbound connectivity to Entra ID, ARM and Key Vault (via Azure NAT Gateway, Azure Firewall, or Private Endpoints + DNS).


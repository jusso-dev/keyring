# Design

The solution design document is the formal design record for Keyring, written for review by architecture, security and operations staff. It covers the solution overview, logical architecture, components, data, integrations, identity and access, security, deployment, operations, risks and decisions, and appendices with every setting.

- Solution design chapters in `docs/design/` (built into PDF/Word on demand with `docs/design/build.sh`)
- [Security architecture and controls](security/01-security.md)
- [Enterprise comparison and migration guide](comparison/01-enterprise-comparison.md)
- [Deployment guide](deploy.md)
- [Developer guide](admin/developer-guide.md)

Printable PDF and Word editions are built from these Markdown sources with the builders in `docs/design/build.sh` and `tools/docs/` (see the [Developer guide](admin/developer-guide.md#8-building-the-pdf-and-word-documentation-suite)); generated binaries are not committed to git.

## Diagrams

![Enterprise solution architecture with Azure icons](diagrams/drawio/export/00-solution-architecture.png)

![SOC logging, correlation and Sentinel telemetry pipeline](diagrams/drawio/export/07-soc-logging-telemetry.png)

The other diagrams (logical architecture, identity and token flows, network and data flows, notification flows, deployment and security controls) are in `docs/diagrams/` and the design document chapters.

## Related

- [Architecture](architecture.md): how the code is laid out, how sign-in and tokens work, and the threat model in engineering detail.
- [Threat model](threat-model.md): trust boundaries, the threat model diagram and every STRIDE threat.
- [Walkthrough guides](guides/00-about.md) and [administrator SOPs](admin/admin-sops.md): step-by-step guides and operational procedures.

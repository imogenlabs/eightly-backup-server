# Eight.ly Backup Server documentation

Start with the [README](../README.md) for what the server is and a ten-minute quick start. The pages here go deeper.

| Page | What it covers |
|:--|:--|
| [Install](installation.md) | Server with Docker, Compose or a Debian package; the agent on each platform; HTTPS; upgrading; removing |
| [The agent](agent.md) | `ebs-agent` commands and flags, enrolling, hooks, Docker volumes, Windows snapshots, restoring |
| [Features](features.md) | Datastores, retention, verify, garbage collection, cloud copies, sync, jobs, alerts, Eight.ly OS |
| [Architecture](architecture.md) | Components, how data is stored, and the backup, restore and enrollment flows |
| [Restore from the cloud](restore-from-cloud.md) | Rebuild a server from its Object Lock copy with a saved recovery key |
| [Troubleshooting](troubleshooting.md) | Symptoms, causes and fixes |
| [Build from source](building.md) | Building, testing and the release process |

## Security documents

| Page | What it covers |
|:--|:--|
| [SECURITY.md](../SECURITY.md) | How to report a vulnerability, supported versions, the security model |
| [Threat model](threat-model/README.md) | Assets, trust boundaries, data flows, attack trees, residual risk |
| [Incident response](INCIDENT-RESPONSE.md) | An operator runbook for a suspected incident |
| [Audit log](audit-store.md) | The tamper-evident log and how to verify it |
| [Manifest signing](manifest-signing.md) | How snapshot manifests are signed and checked |
| [Compliance](../compliance/README.md) | Self-assessment against CIS Docker, OWASP ASVS and NIST CSF, with the evidence |

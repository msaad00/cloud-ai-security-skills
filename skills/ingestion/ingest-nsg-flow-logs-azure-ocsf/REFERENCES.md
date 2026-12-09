# References — ingest-nsg-flow-logs-azure-ocsf

## Source formats and schemas

- **Azure NSG Flow Logs overview** — https://learn.microsoft.com/en-us/azure/network-watcher/network-watcher-nsg-flow-logging-overview
- **Azure Network Watcher** — https://learn.microsoft.com/en-us/azure/network-watcher/
- **OCSF schema** — https://schema.ocsf.io/1.8.0/

## Required permissions

None for the ingestor itself. Upstream export or retrieval is handled outside this skill.

- OCSF 1.8 Network Activity enum: https://schema.ocsf.io/1.8.0/classes/network_activity
- OCSF 1.8 security-control actions: https://schema.ocsf.io/1.8.0/profiles/security_control

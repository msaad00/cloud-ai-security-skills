# References — ingest-vpc-flow-logs-ocsf

## Source format

- **Amazon VPC Flow Logs** — https://docs.aws.amazon.com/vpc/latest/userguide/flow-logs.html
- **Available VPC Flow Log fields** — https://docs.aws.amazon.com/vpc/latest/userguide/flow-log-records.html

## Schema

- **OCSF schema** — https://schema.ocsf.io/1.8.0/

## Required permissions

No AWS API permissions are required by this skill itself. It reads already-exported flow log records from stdin or local files.

- OCSF 1.8 Network Activity enum: https://schema.ocsf.io/1.8.0/classes/network_activity
- OCSF 1.8 security-control actions: https://schema.ocsf.io/1.8.0/profiles/security_control

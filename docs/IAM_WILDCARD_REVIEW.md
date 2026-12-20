# Step Functions wildcard review

Code-scanning alerts [#9](https://github.com/koda-ai-studio/cloud-ai-security-skills/security/code-scanning/9)
and [#10](https://github.com/koda-ai-studio/cloud-ai-security-skills/security/code-scanning/10)
refer to the IAM departures Step Functions execution role.

The CloudWatch Logs statement previously granted `CreateLogGroup`,
`CreateLogStream` and `PutLogEvents` on every resource. Those unnecessary
permissions have been removed from both Terraform and CloudFormation. The
log group is provisioned by the deployment, and Step Functions uses the log
delivery APIs. Lambda logging permissions remain scoped to their log groups.

The remaining eight log-delivery/management actions and four X-Ray actions
require `Resource: "*"`; substituting a log-group or state-machine ARN would
break logging or tracing. This is a service authorization limitation, not a
general exemption for wildcard resources. Official references:

- [Step Functions CloudWatch Logs IAM policy](https://docs.aws.amazon.com/step-functions/latest/dg/cw-logs.html)
- [Step Functions X-Ray IAM policy](https://docs.aws.amazon.com/step-functions/latest/dg/concepts-xray-tracing.html)
- [CloudWatch Logs service authorization](https://docs.aws.amazon.com/service-authorization/latest/reference/list_logs.html)
- [X-Ray service authorization](https://docs.aws.amazon.com/service-authorization/latest/reference/list_xray.html)

Two line-local `TF-SEC-004` exceptions record this limitation beside the
Terraform resource fields. They expire on 2027-03-05 and name the repository
owner for review. Agent-bom retains suppressed findings and their reasons in
its scan evidence; no results are deleted or replaced with a fabricated clean
report. No file-wide or rule-wide exclusion is used.

`scripts/validate_sfn_iam.py` checks the exact action sets in both templates.
It runs in the required skill-contract check and immediately before each IaC
scan. Added broad actions, duplicate wildcard statements, or an unrecognized
policy layout fail validation before SARIF publication. Regression tests
include injected `logs:*`, `iam:DeleteUser`, `*`, and unscoped log writes.

This change does not deploy infrastructure. Existing stacks need the reviewed
Terraform/CloudFormation update to remove the three permissions. GitHub alert
state is updated only after the merged main-branch scan is processed; a PR
scan does not establish that the main alerts are closed.

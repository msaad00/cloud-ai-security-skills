"""Gate the two AWS-required wildcard exceptions before publishing IaC evidence."""

from __future__ import annotations

import re
from pathlib import Path

import yaml

ROOT = Path(__file__).resolve().parents[1]
INFRA = ROOT / "skills/remediation/iam-departures-aws/infra"
REQUIRED = {
    "CloudWatchLogs": [
        "logs:CreateLogDelivery",
        "logs:GetLogDelivery",
        "logs:UpdateLogDelivery",
        "logs:DeleteLogDelivery",
        "logs:ListLogDeliveries",
        "logs:PutResourcePolicy",
        "logs:DescribeResourcePolicies",
        "logs:DescribeLogGroups",
    ],
    "XRayTracing": [
        "xray:PutTraceSegments",
        "xray:PutTelemetryRecords",
        "xray:GetSamplingRules",
        "xray:GetSamplingTargets",
    ],
}


def _tf_block(terraform: str, kind: str, name: str) -> str:
    matches = re.findall(rf'^resource "{kind}" "{name}" \{{(.*?)^\}}', terraform, re.M | re.S)
    if len(matches) != 1:
        raise ValueError(f"expected exactly one literal {kind}.{name}")
    return re.sub(r"(?m)^\s*#.*$", "", matches[0])


def _tokens(block: str) -> list[str]:
    # Retain quoted strings (including spaces), operators and interpolation.
    return re.findall(r'"[^"]*"|[\w.:-]+|[^\s]', block)


def _validate_terraform(terraform: str) -> None:
    role = _tf_block(terraform, "aws_iam_role", "sfn")
    expected_role = """
      name = "iam-departures-sfn-role"
      assume_role_policy = jsonencode({
        Version = "2012-10-17"
        Statement = [{
          Effect = "Allow"
          Principal = { Service = "states.amazonaws.com" }
          Action = "sts:AssumeRole"
          Condition = {
            StringEquals = { "aws:SourceAccount" = local.account_id }
            ArnEquals = { "aws:SourceArn" = "arn:aws:states:${local.region}:${local.account_id}:stateMachine:iam-departures-pipeline" }
          }
        }]
      })
      tags = var.tags
    """
    if _tokens(role) != _tokens(expected_role):
        raise ValueError("Step Functions trust must be scoped to this account and pipeline")
    pipeline = _tf_block(terraform, "aws_sfn_state_machine", "pipeline")
    if not re.search(r'(?m)^\s*name\s*=\s*"iam-departures-pipeline"\s*$', pipeline):
        raise ValueError("state machine name must match the role trust condition")
    if not re.search(r"(?m)^\s*role_arn\s*=\s*aws_iam_role\.sfn\.arn\s*$", pipeline):
        raise ValueError("unreviewed Step Functions execution role")
    logging = re.findall(r"logging_configuration\s*\{([^{}]*(?:\$\{[^}]*\}[^{}]*)*)\}", pipeline)
    if len(logging) != 1 or not re.search(
        r"(?m)^\s*include_execution_data\s*=\s*false\s*$", logging[0]
    ):
        raise ValueError("exclude execution payloads from Step Functions logs")

    # Pin the complete statement structure. Checking only quoted strings would
    # miss dynamic expressions in the action list or additional policy fields.
    policy = _tf_block(terraform, "aws_iam_role_policy", "sfn")
    expected = """
      name = "StepFunctionPolicy"
      role = aws_iam_role.sfn.id
      policy = jsonencode({
        Version = "2012-10-17"
        Statement = [
          {
            Sid = "InvokeLambdas"
            Effect = "Allow"
            Action = "lambda:InvokeFunction"
            Resource = [aws_lambda_function.parser.arn, aws_lambda_function.worker.arn]
          },
          { Sid = "CloudWatchLogs" Effect = "Allow" Action = [LOG_ACTIONS] Resource = "*" },
          { Sid = "XRayTracing" Effect = "Allow" Action = [TRACE_ACTIONS] Resource = "*" }
        ]
      })
    """
    for sid, placeholder in (("CloudWatchLogs", "LOG_ACTIONS"), ("XRayTracing", "TRACE_ACTIONS")):
        actions = ", ".join(f'"{action}"' for action in REQUIRED[sid])
        expected = expected.replace(placeholder, actions)
    if _tokens(policy) != _tokens(expected):
        raise ValueError("Terraform policy differs from reviewed AWS requirements")


def validate(terraform: str, cloudformation: str) -> None:
    _validate_terraform(terraform)
    # BaseLoader reads CloudFormation intrinsic values without executing tags.
    doc = yaml.load(cloudformation, Loader=yaml.BaseLoader)  # nosec B506
    role = doc["Resources"]["StepFunctionRole"]["Properties"]
    pipeline = doc["Resources"]["DeparturesPipeline"]["Properties"]
    if (
        pipeline.get("RoleArn") != "StepFunctionRole.Arn"
        or pipeline["StateMachineName"] != "iam-departures-pipeline"
        or pipeline["LoggingConfiguration"].get("IncludeExecutionData") != "false"
    ):
        raise ValueError("unexpected Step Functions name or payload logging")
    if role["AssumeRolePolicyDocument"]["Statement"] != [
        {
            "Effect": "Allow",
            "Principal": {"Service": "states.amazonaws.com"},
            "Action": "sts:AssumeRole",
            "Condition": {
                "StringEquals": {"aws:SourceAccount": "AWS::AccountId"},
                "ArnEquals": {
                    "aws:SourceArn": "arn:${AWS::Partition}:states:${AWS::Region}:${AWS::AccountId}:stateMachine:iam-departures-pipeline"
                },
            },
        }
    ]:
        raise ValueError("CloudFormation trust must be scoped to this account and pipeline")
    policies = role["Policies"]
    if (
        len(policies) != 1
        or policies[0]["PolicyName"] != "StepFunctionPolicy"
        or role.get("ManagedPolicyArns")
    ):
        raise ValueError("unexpected policies attached to Step Functions role")
    expected = [
        {
            "Sid": "InvokeLambdas",
            "Effect": "Allow",
            "Action": "lambda:InvokeFunction",
            "Resource": ["ParserFunction.Arn", "WorkerFunction.Arn"],
        },
        *(
            {"Sid": sid, "Effect": "Allow", "Action": actions, "Resource": "*"}
            for sid, actions in REQUIRED.items()
        ),
    ]
    if policies[0]["PolicyDocument"]["Statement"] != expected:
        raise ValueError("CloudFormation policy differs from reviewed AWS requirements")


def main() -> int:
    validate((INFRA / "terraform/main.tf").read_text(), (INFRA / "cloudformation.yaml").read_text())
    print("Step Functions wildcard policies match the reviewed AWS-required actions")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

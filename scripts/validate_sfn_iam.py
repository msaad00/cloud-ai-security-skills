"""Gate the two AWS-required wildcard exceptions before publishing IaC evidence."""

from __future__ import annotations

import re
from pathlib import Path

import yaml

ROOT = Path(__file__).resolve().parents[1]
INFRA = ROOT / "skills/remediation/iam-departures-aws/infra"
REQUIRED = {
    "CloudWatchLogs": {
        "logs:CreateLogDelivery",
        "logs:GetLogDelivery",
        "logs:UpdateLogDelivery",
        "logs:DeleteLogDelivery",
        "logs:ListLogDeliveries",
        "logs:PutResourcePolicy",
        "logs:DescribeResourcePolicies",
        "logs:DescribeLogGroups",
    },
    "XRayTracing": {
        "xray:PutTraceSegments",
        "xray:PutTelemetryRecords",
        "xray:GetSamplingRules",
        "xray:GetSamplingTargets",
    },
}


def validate(terraform: str, cloudformation: str) -> None:
    # Deliberately accept only this checked-in literal policy shape. A refactor
    # to dynamic statements needs review instead of silently bypassing the gate.
    match = re.search(r'resource "aws_iam_role_policy" "sfn" \{(.*?)\n\}', terraform, re.S)
    if not match:
        raise ValueError("missing literal Step Functions Terraform policy")
    block = re.sub(r"#.*", "", match[1])
    statements = re.findall(r"\{([^{}]+)\}", block)
    if len(statements) != 3:
        raise ValueError("expected exactly three literal policy statements")
    wildcard = {}
    for statement in statements:
        if re.search(r'Resource\s*=\s*"\*"', statement):
            sid = re.search(r'Sid\s*=\s*"([^"]+)"', statement)
            actions = re.search(r"Action\s*=\s*\[([^\]]+)\]", statement, re.S)
            if not sid or not actions or not re.search(r'Effect\s*=\s*"Allow"', statement):
                raise ValueError("unrecognized wildcard statement")
            if sid[1] in wildcard:
                raise ValueError("duplicate wildcard statement")
            wildcard[sid[1]] = set(re.findall(r'"([^"]+)"', actions[1]))
    invocation = next((s for s in statements if re.search(r'Sid\s*=\s*"InvokeLambdas"', s)), "")
    if not re.search(r'Action\s*=\s*"lambda:InvokeFunction"', invocation) or not re.search(
        r"Resource\s*=\s*\[aws_lambda_function.parser.arn,\s*aws_lambda_function.worker.arn\]",
        invocation,
    ):
        raise ValueError("Lambda invocation must remain scoped to the two workers")
    if wildcard != REQUIRED or len(re.findall(r'Resource\s*=\s*"\*"', block)) != 2:
        raise ValueError("Terraform wildcard actions differ from reviewed AWS requirements")
    # BaseLoader preserves CloudFormation intrinsic tags without executing them.
    # BaseLoader has no Python-object constructors (including unknown tags).
    doc = yaml.load(cloudformation, Loader=yaml.BaseLoader)  # nosec B506
    policies = doc["Resources"]["StepFunctionRole"]["Properties"]["Policies"]
    statements = next(
        p["PolicyDocument"]["Statement"]
        for p in policies
        if p["PolicyName"] == "StepFunctionPolicy"
    )
    if len(statements) != 3:
        raise ValueError("expected exactly three CloudFormation statements")
    wild = [s for s in statements if s.get("Resource") == "*"]
    if (
        len(wild) != 2
        or any(s.get("Effect") != "Allow" for s in wild)
        or {s["Sid"]: set(s["Action"]) for s in wild} != REQUIRED
    ):
        raise ValueError("CloudFormation wildcard actions differ from reviewed AWS requirements")


def main() -> int:
    validate((INFRA / "terraform/main.tf").read_text(), (INFRA / "cloudformation.yaml").read_text())
    print("Step Functions wildcard policies match the reviewed AWS-required actions")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

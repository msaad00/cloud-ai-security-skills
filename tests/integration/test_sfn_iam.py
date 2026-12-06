"""AWS-required wildcard exceptions must not hide new broad grants."""

from __future__ import annotations

import re

import pytest

from scripts.validate_sfn_iam import INFRA, validate

TF = (INFRA / "terraform/main.tf").read_text()
CFN = (INFRA / "cloudformation.yaml").read_text()


def test_templates_keep_only_required_wildcard_actions():
    validate(TF, CFN)


@pytest.mark.parametrize("action", ["logs:PutLogEvents", "logs:*", "iam:DeleteUser", "*"])
def test_terraform_exception_rejects_added_grants(action):
    changed = TF.replace('"logs:CreateLogDelivery",', f'"{action}", "logs:CreateLogDelivery",')
    with pytest.raises(ValueError):
        validate(changed, CFN)


def test_cloudformation_rejects_added_grant():
    changed = CFN.replace(
        "- logs:CreateLogDelivery",
        "- logs:PutLogEvents\n                  - logs:CreateLogDelivery",
    )
    with pytest.raises(ValueError):
        validate(TF, changed)


def test_duplicate_exception_statement_is_rejected():
    changed = re.sub(r'Sid\s*=\s*"XRayTracing"', 'Sid = "CloudWatchLogs"', TF)
    assert changed != TF
    with pytest.raises(ValueError):
        validate(changed, CFN)


def test_missing_literal_policy_fails_closed():
    with pytest.raises(ValueError):
        validate("", CFN)


def test_extra_array_wildcard_is_rejected():
    changed = TF.replace(
        "Resource = [aws_lambda_function.parser.arn, aws_lambda_function.worker.arn]",
        'Resource = ["*"]',
    )
    with pytest.raises(ValueError):
        validate(changed, CFN)


def test_python_yaml_tag_is_never_executed(tmp_path):
    marker = tmp_path / "must-not-exist"
    payload = CFN + f'\nIgnored: !!python/object/apply:os.system ["touch {marker}"]\n'
    validate(TF, payload)
    assert not marker.exists()

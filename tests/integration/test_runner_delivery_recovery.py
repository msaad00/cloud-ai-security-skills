"""Fault injection at the publish/checkpoint boundary; no cloud calls."""

from __future__ import annotations

import base64
import importlib.util
import json
from pathlib import Path
from types import SimpleNamespace

import pytest

ROOT = Path(__file__).resolve().parents[2]


@pytest.fixture(
    params=["aws-s3-sqs-detect", "gcp-gcs-pubsub-detect", "azure-blob-eventgrid-detect"]
)
def runner(request, monkeypatch):
    name = request.param
    spec = importlib.util.spec_from_file_location(
        name, ROOT / "runners" / name / "src/detect_handler.py"
    )
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    items = {}

    class Table:
        def put_item(self, Item, ConditionExpression=None, **kwargs):
            if ConditionExpression and Item["pk"] in items:
                old = items[Item["pk"]]
                raise module.ClientError(
                    {
                        "Error": {"Code": "ConditionalCheckFailedException"},
                        "Item": {
                            k: {"N": str(v)} if isinstance(v, int) else {"S": v}
                            for k, v in old.items()
                        },
                    },
                    "PutItem",
                )
            items[Item["pk"]] = Item.copy()

        def create_entity(self, entity):
            from azure.core.exceptions import ResourceExistsError

            if entity["RowKey"] in items:
                raise ResourceExistsError("exists")
            items[entity["RowKey"]] = entity.copy()

        def get_entity(self, partition_key, row_key):
            return items[row_key].copy()

        def delete_entity(self, partition_key, row_key):
            del items[row_key]

        def upsert_entity(self, entity):
            items[entity["RowKey"]] = entity.copy()

    class Document:
        def __init__(self, uid):
            self.uid = uid

        def create(self, item):
            if self.uid in items:
                raise module.Conflict("exists")
            items[self.uid] = item.copy()

        def get(self):
            return SimpleNamespace(to_dict=lambda: items.get(self.uid, {}).copy())

        def set(self, item):
            items[self.uid] = item.copy()

    if name.startswith("gcp"):
        monkeypatch.setenv("DEDUPE_COLLECTION", "test")
        monkeypatch.setenv("FINDINGS_TOPIC", "test")
        monkeypatch.setattr(
            module,
            "_firestore_client",
            lambda: SimpleNamespace(collection=lambda _: SimpleNamespace(document=Document)),
        )
        monkeypatch.setattr(module, "_publisher_client", lambda: object())

        def invoke():
            return module.handle_pubsub_event({"data": base64.b64encode(b"input").decode()})
    else:
        monkeypatch.setattr(module, "_dedupe_table", lambda: Table())
        invoke = (
            (lambda: module.lambda_handler({"Records": [{"body": "input"}]}, None))
            if name.startswith("aws")
            else (lambda: module.handle_detect_messages(["input"]))
        )
    findings = [json.dumps({"finding_info": {"uid": uid}}) for uid in ["one", "two"]]
    monkeypatch.setattr(module, "_run_skill", lambda _: findings)
    return module, invoke, items, findings


@pytest.mark.parametrize("partial", [False, True])
def test_publish_failure_does_not_suppress_retry(runner, monkeypatch, partial):
    module, invoke, items, findings = runner
    delivered = []
    attempts = 0

    def publish(*args):
        nonlocal attempts
        attempts += 1
        records = args[-1]
        if attempts == 1:
            if partial:
                delivered.append(records[0][1])
            raise RuntimeError("broker unavailable")
        delivered.extend(uid for _, uid in records)

    monkeypatch.setattr(module, "_publish_findings", publish)
    with pytest.raises(RuntimeError, match="broker unavailable"):
        invoke()
    assert invoke()["published"] == 2
    assert set(delivered) == {"one", "two"}
    assert invoke()["duplicates"] == 2
    assert attempts == 2


def test_checkpoint_failure_allows_republication(runner, monkeypatch):
    module, invoke, items, findings = runner
    delivered = []
    monkeypatch.setattr(
        module, "_publish_findings", lambda *args: delivered.extend(uid for _, uid in args[-1])
    )
    original = module._mark_published
    attempts = 0

    def fail_once(uid, payload):
        nonlocal attempts
        attempts += 1
        if attempts == 1:
            raise RuntimeError("checkpoint unavailable")
        original(uid, payload)

    monkeypatch.setattr(module, "_mark_published", fail_once)
    with pytest.raises(RuntimeError, match="checkpoint unavailable"):
        invoke()
    assert invoke()["published"] == 2
    assert delivered == ["one", "two", "one", "two"]
    assert invoke()["duplicates"] == 2


def test_pending_or_legacy_marker_is_not_delivery_evidence(runner, monkeypatch):
    module, invoke, items, findings = runner
    module._put_if_new("one", findings[0])
    items["one"].pop("delivery_status", None)
    monkeypatch.setattr(module, "_publish_findings", lambda *args: None)
    assert invoke()["published"] == 2
    assert invoke()["duplicates"] == 2


def test_aws_conditional_failure_returns_delivery_marker(monkeypatch):
    """Exercise the real boto3 error response shape under moto."""
    import boto3
    from moto import mock_aws

    spec = importlib.util.spec_from_file_location(
        "aws_delivery_moto", ROOT / "runners/aws-s3-sqs-detect/src/detect_handler.py"
    )
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    monkeypatch.setenv("AWS_DEFAULT_REGION", "us-east-1")
    monkeypatch.setenv("DEDUPE_TABLE", "delivery")
    with mock_aws():
        boto3.resource("dynamodb").create_table(
            TableName="delivery",
            KeySchema=[{"AttributeName": "pk", "KeyType": "HASH"}],
            AttributeDefinitions=[{"AttributeName": "pk", "AttributeType": "S"}],
            BillingMode="PAY_PER_REQUEST",
        )
        assert module._put_if_new("one", "payload")
        assert module._put_if_new("one", "payload")
        module._mark_published("one", "payload")
        assert not module._put_if_new("one", "payload")


def test_concurrent_pending_deliveries_may_duplicate_but_do_not_drop(runner, monkeypatch):
    from concurrent.futures import ThreadPoolExecutor
    from threading import Barrier, Lock

    module, invoke, _, _ = runner
    barrier = Barrier(2)
    lock = Lock()
    delivered = []

    def publish(*args):
        barrier.wait(timeout=5)
        with lock:
            delivered.extend(uid for _, uid in args[-1])

    monkeypatch.setattr(module, "_publish_findings", publish)
    with ThreadPoolExecutor(max_workers=2) as pool:
        first, second = pool.submit(invoke), pool.submit(invoke)
        assert first.result(timeout=10)["published"] == 2
        assert second.result(timeout=10)["published"] == 2
    assert sorted(delivered) == ["one", "one", "two", "two"]
    assert invoke()["duplicates"] == 2

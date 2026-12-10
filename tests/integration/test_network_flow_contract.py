"""Actual cloud flow ingestors preserve OCSF decisions through correlation."""

from __future__ import annotations

import pytest

from tests.integration.pipe_harness import DETECTION_DIR, GOLDEN_DIR, INGESTION_DIR, load_module

CASES = [
    ("ingest-vpc-flow-logs-ocsf", "vpc_flow_logs_raw_sample.log", False),
    ("ingest-vpc-flow-logs-gcp-ocsf", "gcp_vpc_flow_logs_raw_sample.jsonl", False),
    ("ingest-nsg-flow-logs-azure-ocsf", "azure_nsg_flow_logs_raw_sample.json", True),
]


@pytest.mark.parametrize("skill,fixture,document", CASES)
@pytest.mark.parametrize("output_format", ["ocsf", "native"])
def test_cloud_decisions_survive_ingestion_and_correlation(skill, fixture, document, output_format):
    ingest = load_module("_network_contract_" + skill, INGESTION_DIR / skill / "src/ingest.py")
    detector = load_module(
        "_network_contract_detector", DETECTION_DIR / "detect-lateral-movement/src/detect.py"
    )
    text = (GOLDEN_DIR / fixture).read_text()
    streams = [text]
    if skill == "ingest-vpc-flow-logs-gcp-ocsf":
        streams.append(text.replace('"ACCEPT"', '"DENIED"'))
    elif document:
        streams.append(text.replace(",A,", ",D,"))
    events = [
        event
        for stream in streams
        for event in ingest.ingest(
            [stream] if document else stream.splitlines(), output_format=output_format
        )
    ]
    assert {event["action_id"] for event in events} == {1, 2}
    assert all(event["activity_id"] == 6 for event in events)
    for flow in events:
        native = output_format == "native"
        provider = flow["provider"] if native else flow["cloud"]["provider"]
        account = flow["account_uid"] if native else flow["cloud"]["account"]["uid"]
        operation, service = {
            "AWS": ("AssumeRole", "sts.amazonaws.com"),
            "GCP": ("GenerateAccessToken", "iamcredentials.googleapis.com"),
            "Azure": ("Microsoft.Authorization/roleAssignments/write", "Microsoft.Authorization"),
        }[provider]
        anchor = {
            "class_uid": 6003,
            "status_id": 1,
            "time": (flow["time_ms"] if native else flow["time"]) - 1000,
            "cloud": {"provider": provider, "account": {"uid": account}},
            "actor": {"session": {"uid": "network-contract-session"}},
            "api": {"operation": operation, "service": {"name": service}},
        }
        # Give every flow sufficient internal traffic, so only its decision can exclude it.
        flow["dst" if native else "dst_endpoint"]["ip"] = "10.0.0.2"
        flow["traffic"]["bytes"] = 4096
        findings = list(detector.detect([anchor, flow]))
        assert len(findings) == (1 if flow["action_id"] == 1 else 0)

        anchor["status_id"] = 2
        assert list(detector.detect([anchor, flow])) == []

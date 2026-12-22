"""Tests for regen_json_error_message_members.

Run with: pytest tools/aws -q  (or: make aws-data-test)
"""
from __future__ import annotations

import json

import regen_json_error_message_members as r


def model(protocols: list[str], prefix: str | None, **errors: list[str]) -> dict:
    metadata = {"protocol": protocols[0], "protocols": protocols}
    if prefix is not None:
        metadata["targetPrefix"] = prefix
    shapes = {name: {"type": "structure", "exception": True, "members": {member: {"shape": "String"} for member in members}}
              for name, members in errors.items()}
    shapes["Input"] = {"type": "structure", "members": {"Message": {"shape": "String"}}}
    return {"metadata": metadata, "shapes": shapes}


def test_only_the_errors_whose_member_is_capitalized_are_kept():
    doc = r.build({
        "dynamodb": model(["json"], "DynamoDB_20120810",
                          TransactionCanceledException=["Message", "CancellationReasons"],
                          ResourceNotFoundException=["message"]),
        "kms": model(["json"], "TrentService", NotFoundException=["message"]),
    }, "botocore test")

    assert doc["_source"] == {"generator": "tools/aws/regen_json_error_message_members.py", "botocore": "botocore test"}
    assert doc["services"] == {"DynamoDB_20120810": ["TransactionCanceledException"]}


def test_a_service_is_read_when_json_is_among_its_protocols_and_has_a_target_prefix():
    doc = r.build({
        "cloudwatch": model(["smithy-rpc-v2-cbor", "json", "query"], "GraniteServiceVersion20100801",
                            ConflictException=["Message"]),
        "lambda": model(["rest-json"], None, ResourceNotFoundException=["Message"]),
        "sqs": model(["query"], "AmazonSQS", QueueDoesNotExist=["Message"]),
    }, "botocore test")

    assert doc["services"] == {"GraniteServiceVersion20100801": ["ConflictException"]}


def test_check_ignores_the_provenance_and_catches_a_changed_error(tmp_path):
    data = tmp_path / "data"
    directory = data / "identitystore" / "2020-06-15"
    directory.mkdir(parents=True)
    (directory / "service-2.json").write_text(
        json.dumps(model(["json"], "AWSIdentityStore", ResourceNotFoundException=["Message"])), encoding="utf-8")
    output = tmp_path / "json-error-message-members.json"

    assert r.main(["--botocore-data", str(data), "--output", str(output)]) == 0
    assert json.loads(output.read_text(encoding="utf-8"))["services"] == {
        "AWSIdentityStore": ["ResourceNotFoundException"]}
    assert r.main(["--check", "--botocore-data", str(data),
                   "--output", str(output)]) == 0

    (directory / "service-2.json").write_text(
        json.dumps(model(["json"], "AWSIdentityStore", ResourceNotFoundException=["message"])), encoding="utf-8")
    assert r.main(["--check", "--botocore-data", str(data), "--output", str(output)]) == 1

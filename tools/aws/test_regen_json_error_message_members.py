"""Tests for regen_json_error_message_members.

Run with: pytest tools/aws -q  (or: make aws-data-test)
"""
from __future__ import annotations

import json

import regen_json_error_message_members as r


def model(protocols: list[str], prefix: str | None, **errors: list[str]) -> dict:
    metadata = {"protocol": protocols[0], "protocols": protocols, "endpointPrefix": "service"}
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
    assert doc["services"] == {"DynamoDB_20120810": ["TransactionCanceledException"], "TrentService": []}


def test_a_service_is_read_when_json_or_cbor_is_among_its_protocols_and_has_a_target_prefix():
    doc = r.build({
        "cloudwatch": model(["smithy-rpc-v2-cbor", "json", "query"], "GraniteServiceVersion20100801",
                            ConflictException=["Message"]),
        "eventbridgev2": model(["smithy-rpc-v2-cbor"], "AWSEventsV2", ResourceNotFoundException=["Message"]),
        "lambda": model(["rest-json"], None, ResourceNotFoundException=["Message"]),
        "sqs": model(["query"], "AmazonSQS", QueueDoesNotExist=["Message"]),
    }, "botocore test")

    assert doc["services"] == {"AWSEventsV2": ["ResourceNotFoundException"],
                               "GraniteServiceVersion20100801": ["ConflictException"]}


def test_a_rest_json_model_is_kept_by_name_with_its_credential_scope_and_the_names_its_body_writes():
    lambda_model = model(["rest-json"], None, ResourceNotFoundException=["Type", "Message"],
                         ResourceConflictException=["message"])
    lambda_model["metadata"].update({"endpointPrefix": "lambda"})
    apigatewayv2 = model(["rest-json"], None, NotFoundException=["Message"], Other=["message"])
    apigatewayv2["metadata"].update({"endpointPrefix": "apigateway"})
    apigatewayv2["shapes"]["NotFoundException"]["members"]["Message"]["locationName"] = "message"
    apigatewayv2["shapes"]["Other"]["members"]["message"]["locationName"] = "Message"
    headed = model(["rest-json"], None, ThrottlingException=["Message"])
    headed["metadata"].update({"endpointPrefix": "headed", "signingName": "signed"})
    headed["shapes"]["ThrottlingException"]["members"]["Message"].update(
        {"location": "header", "locationName": "Message"})

    doc = r.build({"apigatewayv2": apigatewayv2, "headed": headed, "lambda": lambda_model}, "botocore test")

    assert doc["services"] == {}
    assert doc["restJsonModels"] == {
        "apigatewayv2": {"credentialScope": "apigateway", "errors": ["Other"]},
        "headed": {"credentialScope": "signed", "errors": []},
        "lambda": {"credentialScope": "lambda", "errors": ["ResourceNotFoundException"]},
    }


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

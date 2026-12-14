"""Tests for regen_cloudtrail_events.

Run with: pytest tools/aws -q  (or: make aws-data-test)
"""
from __future__ import annotations

import pytest

import regen_cloudtrail_events as r


def reference(*actions: tuple[str, dict]) -> dict:
    return {"Actions": [{"Name": name, "Annotations": {"Properties": properties}} for name, properties in actions]}


WRITE = {"IsWrite": True, "IsPermissionManagement": False, "IsTaggingOnly": False}
READ = {"IsWrite": False, "IsPermissionManagement": False, "IsTaggingOnly": False}
SQS = r.SERVICES["sqs"].management_events
SQS_DATA_READS = {"GetQueueAttributes", "GetQueueUrl", "ListDeadLetterSourceQueues", "ListQueues", "ListQueueTags",
                  "ReceiveMessage"}
SQS_REFERENCE = reference(*[(name, READ if name == "ListMessageMoveTasks" else WRITE) for name in SQS],
                          *[(name, READ if name in SQS_DATA_READS else WRITE)
                            for name in ("ChangeMessageVisibility", "DeleteMessage", "SendMessage", *SQS_DATA_READS)])
SECRETS_READS = {"BatchGetSecretValue", "DescribeSecret", "GetRandomPassword", "GetResourcePolicy",
                 "GetSecretValue", "ListSecretVersionIds", "ListSecrets"}
SECRETS_REFERENCE = reference(*[(name, READ if name in SECRETS_READS else WRITE)
                                for name in r.SERVICES["secretsmanager"].management_events])


def test_only_the_guides_management_events_are_listed():
    document = r.build("sqs", SQS_REFERENCE, "test")
    assert document["managementEvents"] == sorted(SQS)
    assert "ReceiveMessage" not in document["managementEvents"]


def test_read_only_is_the_references_access_level_among_recorded_calls():
    assert r.build("sqs", SQS_REFERENCE, "test")["readOnlyActions"] == sorted(SQS_DATA_READS | {"ListMessageMoveTasks"})
    assert r.build("secretsmanager", SECRETS_REFERENCE, "test")["readOnlyActions"] == sorted(SECRETS_READS)


@pytest.mark.parametrize("service,published", [("sqs", SQS_REFERENCE), ("secretsmanager", SECRETS_REFERENCE)])
def test_a_built_document_is_valid_and_verified(service, published):
    document = r.build(service, published, "test")
    assert r.validate(service, document) == []
    assert r.verify_against(service, document, published) == []


def test_each_service_is_written_to_its_own_file():
    assert r.output_for("secretsmanager").name == "secretsmanager-cloudtrail-events.json"
    assert r.output_for("sqs").name == "sqs-cloudtrail-events.json"


def test_a_read_only_action_that_is_not_recorded_is_a_problem():
    document = dict(r.build("sqs", SQS_REFERENCE, "test"), readOnlyActions=["ListMessageMoveTasks", "PeekMessage"])
    assert any("not a management event" in problem for problem in r.validate("sqs", document))


def test_a_write_listed_as_read_only_fails_verification():
    document = dict(r.build("sqs", SQS_REFERENCE, "test"), readOnlyActions=["DeleteQueue", "ListMessageMoveTasks"])
    assert r.validate("sqs", document) != []
    assert r.verify_against("sqs", document, SQS_REFERENCE) != []


def test_a_secret_read_listed_as_a_write_is_a_problem():
    document = r.build("secretsmanager", SECRETS_REFERENCE, "test")
    document["readOnlyActions"] = [name for name in document["readOnlyActions"] if name != "GetSecretValue"]
    assert any("GetSecretValue" in problem for problem in r.validate("secretsmanager", document))


def test_a_management_event_the_reference_does_not_publish_fails_verification():
    published = reference(*[(name, WRITE) for name in SQS if name != "PurgeQueue"],
                          ("ListMessageMoveTasks", READ))
    assert any("PurgeQueue" in problem
               for problem in r.verify_against("sqs", r.build("sqs", SQS_REFERENCE, "test"), published))


def test_a_call_the_guide_shows_read_only_is_read_only_whatever_its_access_level():
    kms = r.SERVICES["kms"]
    published = reference(*[(action, READ if name.startswith(("List", "Describe", "Get")) else WRITE)
                            for name in kms.management_events
                            for action in kms.reference_actions.get(name, (name,))])
    document = r.build("kms", published, "test")
    assert "Decrypt" in document["readOnlyActions"]
    assert "GenerateRandom" in document["readOnlyActions"]
    assert "ScheduleKeyDeletion" not in document["readOnlyActions"]
    assert r.validate("kms", document) == []
    assert r.verify_against("kms", document, published) == []


def test_a_call_authorized_under_other_actions_is_verified_against_them():
    kms = r.SERVICES["kms"]
    published = reference(*[(name, WRITE) for name in kms.management_events])
    document = r.build("kms", published, "test")
    assert any("'ReEncrypt'" in problem for problem in r.verify_against("kms", document, published))


LAMBDA_READS = {"GetAlias", "GetFunction", "GetFunctionConfiguration", "GetFunctionUrlConfig", "GetPolicy",
                "ListEventSourceMappings", "ListFunctionUrlConfigs", "ListFunctions"}
LAMBDA_REFERENCE = reference(*[(name, READ if name in LAMBDA_READS else WRITE)
                               for name in r.SERVICES["lambda"].management_events])


def test_a_call_its_record_names_otherwise_carries_that_name():
    document = r.build("lambda", LAMBDA_REFERENCE, "test")
    assert document["eventNames"]["UpdateFunctionCode"] == "UpdateFunctionCode20150331v2"
    assert "CreateFunctionUrlConfig" not in document["eventNames"]
    assert r.validate("lambda", document) == []
    assert "eventNames" not in r.build("sqs", SQS_REFERENCE, "test")


def test_an_event_name_for_a_call_that_is_not_a_management_event_is_a_problem():
    document = r.build("lambda", LAMBDA_REFERENCE, "test")
    document["eventNames"] = dict(document["eventNames"], Invoke="Invoke20150331")
    assert r.validate("lambda", document) != []


def test_a_call_authorized_under_other_actions_is_read_only_when_they_all_are():
    bedrock = r.SERVICES["bedrock"]
    reads = {"InvokeModel", "InvokeModelWithResponseStream", "ListGuardrails"}
    published = reference(*[(action, READ if action in reads else WRITE)
                            for name in bedrock.management_events
                            for action in bedrock.reference_actions.get(name, (name,))])
    document = r.build("bedrock", published, "test")
    assert {"Converse", "ConverseStream", "InvokeModel"} <= set(document["readOnlyActions"])
    assert r.validate("bedrock", document) == []
    assert r.verify_against("bedrock", document, published) == []
    written = reference(*[(action, WRITE if action == "InvokeModel" else READ)
                          for name in bedrock.management_events
                          for action in bedrock.reference_actions.get(name, (name,))])
    assert "Converse" not in r.build("bedrock", written, "test")["readOnlyActions"]


APIGATEWAY_REFERENCE = reference(("GET", READ), ("POST", WRITE), ("PUT", WRITE), ("PATCH", WRITE), ("DELETE", WRITE))


def test_a_call_authorized_by_its_method_is_read_only_when_that_methods_action_is():
    document = r.build("apigateway", APIGATEWAY_REFERENCE, "test")
    assert "GetRestApi" in document["readOnlyActions"]
    assert "GetApi" in document["readOnlyActions"]
    assert "CreateRestApi" not in document["readOnlyActions"]
    assert "UpdateStage" not in document["readOnlyActions"]
    assert r.validate("apigateway", document) == []
    assert r.verify_against("apigateway", document, APIGATEWAY_REFERENCE) == []


def test_a_call_authorized_by_its_method_is_verified_against_the_methods_actions():
    document = r.build("apigateway", APIGATEWAY_REFERENCE, "test")
    without_delete = reference(("GET", READ), ("POST", WRITE), ("PUT", WRITE), ("PATCH", WRITE))
    assert any("'DeleteRestApi' is not" in problem
               for problem in r.verify_against("apigateway", document, without_delete))


def test_a_model_service_records_every_operation_of_its_model_the_reference_publishes(monkeypatch):
    monkeypatch.setattr(r, "model_operations", lambda model: {
        "DescribeInstances", "TerminateInstances", "GetPasswordData", "CreateVpc", "DescribeUnpublished"})
    published = reference(("DescribeInstances", READ), ("TerminateInstances", WRITE), ("GetPasswordData", READ),
                          ("CreateVpc", WRITE), ("CreateNotInTheModel", WRITE))
    document = r.build("ec2", published, "test")
    assert document["managementEvents"] == ["CreateVpc", "DescribeInstances", "GetPasswordData", "TerminateInstances"]
    assert document["readOnlyActions"] == ["DescribeInstances", "GetPasswordData"]
    assert r.validate("ec2", document) == []
    assert r.verify_against("ec2", document, published) == []
    dropped = dict(document, managementEvents=["CreateVpc", "DescribeInstances", "GetPasswordData"],
                   readOnlyActions=["DescribeInstances", "GetPasswordData"])
    assert any("every operation" in problem for problem in r.verify_against("ec2", dropped, published))



def test_the_guides_data_events_are_listed_apart_with_their_access_level():
    document = r.build("sqs", SQS_REFERENCE, "test")
    assert document["dataEvents"] == sorted(r.SERVICES["sqs"].data_events)
    assert "SendMessageBatch" in document["dataEvents"]
    assert "ReceiveMessage" in document["readOnlyActions"]
    assert "SendMessage" not in document["readOnlyActions"]
    assert r.validate("sqs", document) == []
    assert r.verify_against("sqs", document, SQS_REFERENCE) == []


def test_a_call_both_a_management_and_a_data_event_is_a_problem():
    document = r.build("sqs", SQS_REFERENCE, "test")
    document["dataEvents"] = sorted(document["dataEvents"] + ["PurgeQueue"])
    assert any("PurgeQueue" in problem for problem in r.validate("sqs", document))


def test_dynamodb_transactions_and_partiql_take_the_access_level_their_records_show():
    dynamodb = r.SERVICES["dynamodb"]
    reads = {"BatchGetItem", "GetItem", "Query", "Scan", "SearchVectors", "GetRecords", "GetShardIterator",
             "PartiQLSelect", "ConditionCheckItem"}
    published = reference(*[(action, READ if action in reads or action.startswith(("Describe", "List", "Get"))
                             else WRITE)
                            for name in (*dynamodb.management_events, *dynamodb.data_events)
                            for action in dynamodb.reference_actions.get(name, (name,))])
    document = r.build("dynamodb", published, "test")
    assert "TransactGetItems" in document["readOnlyActions"]
    assert "ExecuteStatement" not in document["readOnlyActions"]
    assert "TransactWriteItems" not in document["readOnlyActions"]
    assert "GetRecords" in document["readOnlyActions"]
    assert r.validate("dynamodb", document) == []
    assert r.verify_against("dynamodb", document, published) == []

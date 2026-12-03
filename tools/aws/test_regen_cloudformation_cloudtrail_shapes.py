"""Tests for regen_cloudformation_cloudtrail_shapes: which member traits it reads past, and that it keeps
no error map, so a failed call's code is recorded as answered.

Run with: pytest tools/aws -q  (or: make aws-data-test)
"""
from __future__ import annotations

import pytest

import regen_cloudformation_cloudtrail_shapes as cloudtrail
import request_shapes as r

GENERATOR = "tools/aws/regen_cloudformation_cloudtrail_shapes.py"


def model(token_traits: dict) -> dict:
    return {"operations": {"CreateStackSet": {"input": {"shape": "CreateStackSetInput"},
                                              "output": {"shape": "CreateStackSetOutput",
                                                         "resultWrapper": "CreateStackSetResult"}}},
            "shapes": {
                "CreateStackSetInput": {"type": "structure", "members": {
                    "StackSetName": {"shape": "StackSetName"},
                    "ClientRequestToken": {"shape": "ClientRequestToken", **token_traits}}},
                "CreateStackSetOutput": {"type": "structure", "members": {"StackSetId": {"shape": "StackSetId"}}},
                "StackSetName": {"type": "string"},
                "StackSetId": {"type": "string"},
                "ClientRequestToken": {"type": "string"},
                "NameAlreadyExistsException": {"type": "structure", "members": {}, "exception": True,
                                               "error": {"code": "NameAlreadyExistsException"}}}}


def test_an_idempotency_token_is_read_as_any_member():
    built = r.build(model({"idempotencyToken": True}), "botocore test", GENERATOR, results=True, sensitive=True,
                    check=cloudtrail.readable)
    assert built["shapes"]["CreateStackSetInput"]["members"]["ClientRequestToken"] == "ClientRequestToken"
    assert built["results"]["CreateStackSet"] == {"shape": "CreateStackSetOutput",
                                                  "resultWrapper": "CreateStackSetResult"}
    assert "errors" not in built


def test_a_trait_the_record_does_not_read_stops_the_generation():
    with pytest.raises(ValueError, match="hostLabel"):
        r.build(model({"hostLabel": True}), "botocore test", GENERATOR, check=cloudtrail.readable)

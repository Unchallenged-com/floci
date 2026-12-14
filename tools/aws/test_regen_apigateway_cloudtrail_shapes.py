"""Tests for regen_apigateway_cloudtrail_shapes and regen_apigatewayv2_cloudtrail_shapes: the shapes they vendor are
those of the calls API Gateway records, and V2's members are keyed by the names its JSON gives them.

Run with: pytest tools/aws -q  (or: make aws-data-test)
"""
from __future__ import annotations

import pytest

import regen_apigateway_cloudtrail_shapes as rest
import regen_apigatewayv2_cloudtrail_shapes as v2
import regen_cloudtrail_events as events
import request_shapes as r

GENERATOR = "tools/aws/regen_apigatewayv2_cloudtrail_shapes.py"

MODEL = {"metadata": {"protocol": "rest-json"}, "operations": {
    "CreateStage": {"input": {"shape": "CreateStageRequest"}}}, "shapes": {
    "CreateStageRequest": {"type": "structure", "members": {
        "ApiId": {"shape": "name", "location": "uri", "locationName": "apiId"},
        "StageName": {"shape": "name", "locationName": "stageName"}}},
    "name": {"type": "string"}}}


def test_the_vendored_operations_are_the_api_gateway_management_events_floci_records():
    assert sorted(set(rest.OPERATIONS) | set(v2.OPERATIONS)) == sorted(events.SERVICES["apigateway"].management_events)


def test_a_body_member_is_keyed_by_its_json_name_and_a_located_one_by_its_own():
    shapes = r.build(MODEL, "botocore test", GENERATOR, check=v2.readable, located=True, json_names=True)["shapes"]
    assert shapes["CreateStageRequest"]["members"] == {"ApiId": "name", "stageName": "name"}
    assert shapes["CreateStageRequest"]["locations"] == {"ApiId": {"location": "uri", "name": "apiId"}}


def test_two_members_keyed_alike_stop_the_generation():
    model = {"operations": {"PutIntegration": {"input": {"shape": "PutIntegrationRequest"}}}, "shapes": {
        "PutIntegrationRequest": {"type": "structure", "members": {
            "httpMethod": {"shape": "name"},
            "integrationHttpMethod": {"shape": "name", "locationName": "httpMethod"}}},
        "name": {"type": "string"}}}
    with pytest.raises(ValueError, match="two members named httpMethod"):
        r.build(model, "botocore test", GENERATOR, json_names=True)

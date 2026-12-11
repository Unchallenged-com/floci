"""Tests for regen_elbv2_cloudtrail_shapes: a record names a failed call's error after the shape that answers its
code, and a member trait the record does not read stops the generation.

Run with: pytest tools/aws -q  (or: make aws-data-test)
"""
from __future__ import annotations

import pytest

import regen_elbv2_cloudtrail_shapes as cloudtrail
import request_shapes as r

GENERATOR = "tools/aws/regen_elbv2_cloudtrail_shapes.py"

MODEL = {"operations": {"DescribeLoadBalancers": {"input": {"shape": "DescribeLoadBalancersInput"}}}, "shapes": {
    "DescribeLoadBalancersInput": {"type": "structure", "members": {"Names": {"shape": "LoadBalancerNames"}}},
    "LoadBalancerNames": {"type": "list", "member": {"shape": "LoadBalancerName"}},
    "LoadBalancerName": {"type": "string"},
    "LoadBalancerNotFoundException": {"type": "structure", "members": {}, "exception": True,
                                      "error": {"code": "LoadBalancerNotFound", "httpStatusCode": 400}}}}


def test_an_error_is_recorded_under_the_shape_that_answers_its_code():
    errors = r.build(MODEL, "botocore test", GENERATOR, errors=True, check=cloudtrail.readable)["errors"]
    assert errors == {"LoadBalancerNotFound": "LoadBalancerNotFoundException"}


def test_a_member_trait_the_record_does_not_read_stops_the_generation():
    model = {**MODEL, "shapes": {**MODEL["shapes"], "DescribeLoadBalancersInput": {
        "type": "structure", "members": {"Names": {"shape": "LoadBalancerNames", "location": "header"}}}}}
    with pytest.raises(ValueError):
        r.build(model, "botocore test", GENERATOR, errors=True, check=cloudtrail.readable)

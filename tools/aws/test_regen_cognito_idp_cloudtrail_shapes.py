"""Tests for regen_cognito_idp_cloudtrail_shapes: the shapes it vendors are those of the calls Cognito records.

Run with: pytest tools/aws -q  (or: make aws-data-test)
"""
from __future__ import annotations

import regen_cloudtrail_events as events
import regen_cognito_idp_cloudtrail_shapes as cloudtrail


def test_the_vendored_operations_are_the_cognito_management_events_floci_records():
    assert sorted(cloudtrail.OPERATIONS) == sorted(events.SERVICES["cognito-idp"].management_events)

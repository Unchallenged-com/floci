"""Tests for regen_states_cloudtrail_shapes: the shapes it vendors are those of the calls Step Functions records.

Run with: pytest tools/aws -q  (or: make aws-data-test)
"""
from __future__ import annotations

import regen_cloudtrail_events as events
import regen_states_cloudtrail_shapes as cloudtrail


def test_the_vendored_operations_are_the_step_functions_management_events_floci_records():
    assert sorted(cloudtrail.OPERATIONS) == sorted(events.SERVICES["states"].management_events)

"""Tests for regen_autoscaling_cloudtrail_shapes: the shapes it vendors are those of the calls Auto Scaling records.

Run with: pytest tools/aws -q  (or: make aws-data-test)
"""
from __future__ import annotations

import regen_autoscaling_cloudtrail_shapes as cloudtrail
import regen_cloudtrail_events as events


def test_the_vendored_operations_are_the_auto_scaling_management_events_floci_records():
    assert sorted(cloudtrail.OPERATIONS) == sorted(events.SERVICES["autoscaling"].management_events)

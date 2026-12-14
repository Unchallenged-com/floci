"""Tests for regen_scheduler_cloudtrail_shapes: the shapes it vendors are those of the calls Scheduler records.

Run with: pytest tools/aws -q  (or: make aws-data-test)
"""
from __future__ import annotations

import regen_cloudtrail_events as events
import regen_scheduler_cloudtrail_shapes as cloudtrail


def test_the_vendored_operations_are_the_scheduler_management_events_floci_records():
    assert sorted(cloudtrail.OPERATIONS) == sorted(events.SERVICES["scheduler"].management_events)

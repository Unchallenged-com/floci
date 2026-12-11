"""Tests for regen_ecs_cloudtrail_shapes: the shapes it vendors are those of the calls ECS records.

Run with: pytest tools/aws -q  (or: make aws-data-test)
"""
from __future__ import annotations

import regen_cloudtrail_events as events
import regen_ecs_cloudtrail_shapes as cloudtrail


def test_the_vendored_operations_are_the_ecs_management_events_floci_records():
    assert sorted(cloudtrail.OPERATIONS) == sorted(events.SERVICES["ecs"].management_events)


def test_the_data_events_the_guide_lists_are_not_vendored():
    assert {"Poll", "StartTelemetrySession", "PutSystemLogEvents"}.isdisjoint(cloudtrail.OPERATIONS)

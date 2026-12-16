"""Tests for regen_kinesis_cloudtrail_shapes: the shapes it vendors are those of the calls Kinesis records.

Run with: pytest tools/aws -q  (or: make aws-data-test)
"""
from __future__ import annotations

import regen_cloudtrail_events as events
import regen_kinesis_cloudtrail_shapes as cloudtrail


def test_the_vendored_operations_are_the_kinesis_events_floci_records():
    kinesis = events.SERVICES["kinesis"]
    assert sorted(cloudtrail.OPERATIONS) == sorted((*kinesis.management_events, *kinesis.data_events))

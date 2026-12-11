"""Tests for regen_ec2_cloudtrail_requests: how each Query member of an EC2 call the WSDL defines is matched to
the name its CloudTrail record writes it under.

Run with: pytest tools/aws -q  (or: make aws-data-test)
"""
from __future__ import annotations

import pytest

import regen_ec2_cloudtrail_requests as r

SHAPES = {
    "DescribeInstancesRequest": {"type": "structure", "members": {
        "InstanceIds": {"shape": "InstanceIdList", "locationName": "InstanceId"},
        "Filters": {"shape": "FilterList", "locationName": "Filter"},
        "MaxResults": {"shape": "Integer", "locationName": "maxResults"},
        "IncludeManagedResources": {"shape": "Boolean"},
        "DryRun": {"shape": "Boolean", "locationName": "dryRun"},
        "Settings": {"shape": "Settings"}}},
    "InstanceIdList": {"type": "list", "member": {"shape": "String", "locationName": "InstanceId"}},
    "FilterList": {"type": "list", "member": {"shape": "Filter", "locationName": "Filter"}},
    "Filter": {"type": "structure", "members": {
        "Name": {"shape": "String"}, "Values": {"shape": "ValueList", "locationName": "Value"}}},
    "ValueList": {"type": "list", "member": {"shape": "String", "locationName": "item"}},
    "Settings": {"type": "structure", "members": {"Mode": {"shape": "String"}}},
    "CreateVolumeRequest": {"type": "structure", "members": {
        "Size": {"shape": "Integer"}, "UserData": {"shape": "Secret"},
        "TagSpecifications": {"shape": "TagSpecificationList", "locationName": "TagSpecification"}}},
    "TagSpecificationList": {"type": "list", "member": {"shape": "String"}},
    "Secret": {"type": "string", "sensitive": True},
    "String": {"type": "string"}, "Integer": {"type": "integer"}, "Boolean": {"type": "boolean"},
}
MODEL = {"operations": {"DescribeInstances": {"input": {"shape": "DescribeInstancesRequest"}},
                        "CreateVolume": {"input": {"shape": "CreateVolumeRequest"}}},
         "shapes": SHAPES}
SOURCE = {"_source": {"wsdl": "https://s3.amazonaws.com/ec2-downloads/ec2.wsdl"}, "operations": {
    "DescribeInstances": {"instancesSet": {"item": {"instanceId": "string"}},
                          "filterSet": {"item": {"name": "string", "valueSet": {"item": {"value": "string"}}}},
                          "maxResults": "int"},
    "CreateVolume": {"size": "string", "userData": "string"},
    "BundleInstance": {"instanceId": "string"},
}}


@pytest.fixture(autouse=True)
def recorded(monkeypatch):
    monkeypatch.setattr(r, "RECORDED", {"DescribeInstances": {"filterSet": "Filter", "instancesSet": "InstanceId"}})


def build() -> dict:
    return r.build(MODEL, SOURCE, "botocore test", "tools/aws/regen_ec2_cloudtrail_requests.py")


def test_a_list_of_scalars_is_written_under_the_wsdl_list_whose_item_holds_it():
    members = build()["operations"]["DescribeInstances"]["members"]
    assert members["InstanceId.#"] == {"path": "instancesSet.items.#.instanceId", "type": "string"}


def test_a_list_of_structures_is_written_under_the_wsdl_list_named_after_it():
    members = build()["operations"]["DescribeInstances"]["members"]
    assert members["Filter.#.Name"] == {"path": "filterSet.items.#.name", "type": "string"}
    assert members["Filter.#.Value.#"] == {"path": "filterSet.items.#.valueSet.items.#.value", "type": "string"}


def test_a_scalar_is_typed_as_the_wsdl_types_it():
    operations = build()["operations"]
    assert operations["DescribeInstances"]["members"]["MaxResults"]["type"] == "number"
    assert operations["CreateVolume"]["members"]["Size"] == {"path": "size", "type": "string"}


def test_a_scalar_the_wsdl_does_not_name_is_written_in_lower_camel_case_as_its_model_types_it():
    members = build()["operations"]["DescribeInstances"]["members"]
    assert members["IncludeManagedResources"] == {"path": "includeManagedResources", "type": "boolean"}


def test_a_sensitive_member_is_marked_and_dry_run_is_left_out():
    operations = build()["operations"]
    assert operations["CreateVolume"]["members"]["UserData"]["type"] == "sensitive"
    assert "DryRun" not in operations["DescribeInstances"]["members"]


def test_a_structure_the_wsdl_does_not_name_is_left_out_and_tags_follow_the_records():
    operations = build()["operations"]
    assert operations["DescribeInstances"]["unrecorded"] == ["Settings"]
    assert operations["CreateVolume"]["members"]["TagSpecification.#.Tag.#.Key"]["path"] == \
        "tagSpecificationSet.items.#.tags.#.key"


def test_only_the_lists_a_record_shows_empty_are_written_empty():
    operations = build()["operations"]
    assert operations["DescribeInstances"]["emptyLists"] == {"filterSet": "Filter", "instancesSet": "InstanceId"}
    assert "emptyLists" not in operations["CreateVolume"]


def test_a_call_the_model_does_not_define_is_left_out():
    assert "BundleInstance" not in build()["operations"]


def test_an_empty_list_filled_by_a_member_the_call_lacks_is_refused(monkeypatch):
    monkeypatch.setattr(r, "RECORDED", {"DescribeInstances": {"vpcSet": "VpcId"}})
    with pytest.raises(ValueError):
        build()


def test_a_built_document_is_valid():
    assert r.validate(build()) == []

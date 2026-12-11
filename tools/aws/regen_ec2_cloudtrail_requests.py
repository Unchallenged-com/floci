#!/usr/bin/env python3
"""Regenerate src/main/resources/aws/ec2-cloudtrail-requests.json: how a CloudTrail record writes the members of
each EC2 call the EC2 WSDL defines.

CloudTrail records every EC2 call ("All Amazon EC2 API actions are logged as management events",
https://docs.aws.amazon.com/AWSEC2/latest/APIReference/using-cloudtrail.html), in one of two forms, as every
record from 2024 on of the 124 EC2 calls they show writes it:

- A call the EC2 WSDL defines (tools/aws/sources/ec2-wsdl-requests.json, vendored by fetch_ec2_wsdl_requests.py)
  is written in its request type's names: a list as {"items": [...]}, each entry its `item` element,
  ("instancesSet": {"items": [{"instanceId": ...}]}), a scalar typed as the WSDL types it (CreateVolume's size,
  an xs:string, as text; maxCount, an xs:int, as a number), a member the API gained after the WSDL's version
  under its Query name in lower camel case (DescribeVpcs's maxResults, DescribeInstanceAttribute's attribute,
  TerminateInstances's force).
- Any other call is written as its request XML (`Ec2CloudTrailEvents`), which needs no table.

This file is the first form's table: for each operation, each Query member of botocore's model (the names on the
wire, InstanceId.1 written InstanceId.#) with the path and type the record writes it under. A Query member is
matched to the WSDL element of its name (case aside); a list of scalars to the list whose item holds the one
element of that name (InstanceId to instancesSet's instanceId); a list of structures to the list named after it
(Filter to filterSet, IpPermissions to ipPermissions). A scalar the WSDL does not name is written under its Query
name in lower camel case, as the records write such members. A list or structure the WSDL does not name, and
DryRun, which no record shows, are left out (`unrecorded`), but for those RECORDED names after a record.

A list is written {} when the request leaves it out, but not every one: DescribeInstances writes
"instancesSet": {} and "filterSet": {} while DescribeRegions writes "regionSet": {} and no filterSet. So only the
lists a record shows {} are (`emptyLists`, from RECORDED), each with the Query member whose entries fill it.

The model is botocore's `ec2/2016-11-15/` (Apache-2.0, https://github.com/boto/botocore), located as
request_shapes locates it.

Run from anywhere in the repo:
    python3 tools/aws/regen_ec2_cloudtrail_requests.py            # rewrite the vendored file in place
    python3 tools/aws/regen_ec2_cloudtrail_requests.py --check    # exit 1 when the vendored file is stale
"""
from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

from regen_partitions import resolve_botocore_data, strip_source
from request_shapes import REPO_ROOT, generator_name, load_model, render

SOURCE = REPO_ROOT / "tools/aws/sources/ec2-wsdl-requests.json"
OUTPUT = REPO_ROOT / "src/main/resources/aws/ec2-cloudtrail-requests.json"
MODEL = Path("ec2/2016-11-15")

# The WSDL's XML Schema types a record writes as a number or a boolean; any other as text.
NUMBERS = {"int", "long", "integer", "short", "double", "float", "decimal"}
BOOLEANS = {"boolean"}
# Botocore's types a record writes as a number or a boolean, for a scalar the WSDL does not name.
MODEL_NUMBERS = {"integer", "long", "double", "float"}
MODEL_BOOLEANS = {"boolean"}
# No record shows the DryRun flag.
LEFT_OUT = {"DryRun"}

# The tags a call is created with, written as the records of RunInstances (2024-09-11), CreateSecurityGroup,
# CreateSnapshot and CreateVolume (2023-07-10) and CreateNetworkAcl (2021-01-12) write them, on every call
# the WSDL defines that takes them: {"items": [{"resourceType", "tags": [{"key", "value"}]}]}.
TAG_SPECIFICATIONS = {
    "TagSpecification.#.ResourceType": {"path": "tagSpecificationSet.items.#.resourceType", "type": "string"},
    "TagSpecification.#.Tag.#.Key": {"path": "tagSpecificationSet.items.#.tags.#.key", "type": "string"},
    "TagSpecification.#.Tag.#.Value": {"path": "tagSpecificationSet.items.#.tags.#.value", "type": "string"},
}

# What the records of a call show beyond its WSDL type, each from the records cited: the lists written {} when
# the request leaves them out, by the Query member whose entries fill each (None when none does). A record from 2024 on is cited by
# its date; TrailDiscover's are refused or failed calls, which keep their members.
FILTER: dict[str, str | None] = {"filterSet": "Filter"}
RECORDED: dict[str, dict[str, str | None]] = {
    # 2026-07-06 to 2026-07-15 (CloudTrail log files), and a refused one of 2024-08-18: a filterSet, which no
    # member of the request fills.
    "DescribeAccountAttributes": {"accountAttributeNameSet": "AttributeName", "filterSet": None},
    # 2026-07-08 and 2026-07-10 (log files).
    "DescribeAddresses": {"allocationIdsSet": "AllocationId", "publicIpsSet": "PublicIp", **FILTER},
    # 2024-08-18 (refused): the zone IDs, a list the WSDL does not name, availabilityZoneIdSet.
    "DescribeAvailabilityZones": {"availabilityZoneIdSet": "ZoneId", "availabilityZoneSet": "ZoneName"},
    # 2026-07-08 and 2026-07-10 (log files).
    "DescribeCustomerGateways": {"customerGatewaySet": "CustomerGatewayId", **FILTER},
    "DescribeDhcpOptions": {"dhcpOptionsSet": "DhcpOptionsId", **FILTER},
    # 2026-07-09 and 2026-07-10 (log files), and 2024-08-18 (refused) for the owners.
    "DescribeImages": {"executableBySet": "ExecutableBy", "imagesSet": "ImageId", "ownersSet": "Owner", **FILTER},
    # 2025-10-12.
    "DescribeInstanceStatus": {"instancesSet": "InstanceId", **FILTER},
    # 2026-07-10 to 2026-08-28 (log files and an incident fixture), and 2024-08-01.
    "DescribeInstances": {"instancesSet": "InstanceId", **FILTER},
    # 2026-07-11 and 2026-07-13 (log files).
    "DescribeInternetGateways": {"internetGatewayIdSet": "InternetGatewayId", **FILTER},
    # 2026-07-10 and 2026-07-11 (log files): the key pair IDs, a list the WSDL does not name, keyPairIdSet.
    "DescribeKeyPairs": {"keyPairIdSet": "KeyPairId", "keySet": "KeyName", **FILTER},
    # 2026-07-06 and 2026-07-08 (log files).
    "DescribeNetworkAcls": {"networkAclIdSet": "NetworkAclId", **FILTER},
    # 2026-03-11 and 2026-07-08 to 2026-07-10 (log files).
    "DescribeNetworkInterfaces": {"networkInterfaceIdSet": "NetworkInterfaceId", **FILTER},
    # 2026-07-10 and 2026-07-11 (log files): the group IDs, a list the WSDL does not name, placementGroupIdSet.
    "DescribePlacementGroups": {"placementGroupIdSet": "GroupId", "placementGroupSet": "GroupName", **FILTER},
    # 2026-07-06 and 2026-07-08 (log files), and 2024-08-18 (refused): no filterSet.
    "DescribeRegions": {"regionSet": "RegionName"},
    # 2026-07-10 and 2026-07-12 (log files).
    "DescribeReservedInstances": {"reservedInstancesSet": "ReservedInstancesId", **FILTER},
    "DescribeRouteTables": {"routeTableIdSet": "RouteTableId", **FILTER},
    "DescribeSecurityGroups": {"securityGroupIdSet": "GroupId", "securityGroupSet": "GroupName", **FILTER},
    # 2025-10-12 and 2026-07-08 to 2026-07-11 (log files): the accounts a snapshot is restorable by, a list
    # the WSDL names restorableBySet, sharedUsersSet.
    "DescribeSnapshots": {"sharedUsersSet": "RestorableBy", "snapshotSet": "SnapshotId", **FILTER},
    "DescribeSpotInstanceRequests": {"spotInstanceRequestIdSet": "SpotInstanceRequestId", **FILTER},
    "DescribeSubnets": {"subnetSet": "SubnetId", **FILTER},
    # 2025-10-12.
    "DescribeTags": {**FILTER},
    "DescribeVolumeStatus": {"volumeSet": "VolumeId", **FILTER},
    # 2026-07-06 and 2026-07-11 (log files).
    "DescribeVolumes": {"volumeSet": "VolumeId", **FILTER},
    "DescribeVpcPeeringConnections": {"vpcPeeringConnectionIdSet": "VpcPeeringConnectionId", **FILTER},
    "DescribeVpcs": {"vpcSet": "VpcId", **FILTER},
    "DescribeVpnConnections": {"vpnConnectionSet": "VpnConnectionId", **FILTER},
    "DescribeVpnGateways": {"vpnGatewaySet": "VpnGatewayId", **FILTER},
}


def query_name(member: str, spec: dict) -> str:
    """A member's name on the wire, as EC2's Query protocol serializes it: its queryName, else its
    locationName capitalized, else its own name."""
    if "queryName" in spec:
        return spec["queryName"]
    if "locationName" in spec:
        return spec["locationName"][:1].upper() + spec["locationName"][1:]
    return member


def lower_camel(name: str) -> str:
    return name[:1].lower() + name[1:]


def is_list(element: object) -> bool:
    """Whether a WSDL element is a list: a complex type holding only its repeated item."""
    return isinstance(element, dict) and list(element) == ["item"]


def scalar_type(kind: str) -> str:
    return "number" if kind in NUMBERS else "boolean" if kind in BOOLEANS else "string"


def model_type(shape: dict) -> str:
    if shape.get("sensitive"):
        return "sensitive"
    kind = shape["type"]
    return "number" if kind in MODEL_NUMBERS else "boolean" if kind in MODEL_BOOLEANS else "string"


def match(model: dict, shape_name: str, wsdl: dict | None, query: str, path: str,
          members: dict[str, dict], unrecorded: list[str]) -> None:
    """Map each member of `shape_name` under the Query prefix `query` to the record path under `path`."""
    shapes = model["shapes"]
    by_name = {name.lower(): name for name in (wsdl or {})}
    for member, spec in shapes[shape_name].get("members", {}).items():
        name = query_name(member, spec)
        if name in LEFT_OUT:
            continue
        shape = shapes[spec["shape"]]
        found = by_name.get(name.lower())
        if shape["type"] == "structure":
            element = wsdl.get(found) if found else None
            if isinstance(element, dict) and element and not is_list(element):
                match(model, spec["shape"], element, f"{query}{name}.", f"{path}{found}.", members, unrecorded)
            else:
                unrecorded.append(query + name)
        elif shape["type"] == "list":
            element_shape = shapes[shape["member"]["shape"]]
            listed = None
            for candidate, element in (wsdl or {}).items():
                if not is_list(element):
                    continue
                item = element["item"]
                if element_shape["type"] != "structure":
                    if isinstance(item, dict) and len(item) == 1 and next(iter(item)).lower() == name.lower():
                        listed = (candidate, next(iter(item)))
                        break
                elif candidate.lower() in (name.lower(), name.lower() + "set", name.lower() + "s"):
                    listed = (candidate, None)
                    break
            if listed is None:
                unrecorded.append(f"{query}{name}.#")
            elif listed[1] is not None:
                item = wsdl[listed[0]]["item"][listed[1]]
                members[f"{query}{name}.#"] = {
                    "path": f"{path}{listed[0]}.items.#.{listed[1]}",
                    "type": "sensitive" if element_shape.get("sensitive") else
                    scalar_type(item if isinstance(item, str) else "string")}
            else:
                match(model, shape["member"]["shape"], wsdl[listed[0]]["item"], f"{query}{name}.#.",
                      f"{path}{listed[0]}.items.#.", members, unrecorded)
        elif shape["type"] == "map":
            unrecorded.append(query + name)
        elif found and isinstance(wsdl[found], str):
            members[query + name] = {"path": path + found,
                                     "type": "sensitive" if shape.get("sensitive") else scalar_type(wsdl[found])}
        else:
            members[query + name] = {"path": path + lower_camel(name), "type": model_type(shape)}


def build(model: dict, source: dict, provenance: str, generator: str) -> dict:
    operations: dict[str, dict] = {}
    for operation, wsdl in source["operations"].items():
        if operation not in model["operations"]:
            continue
        members: dict[str, dict] = {}
        unrecorded: list[str] = []
        request = model["operations"][operation].get("input")
        if request:
            match(model, request["shape"], wsdl, "", "", members, unrecorded)
        if "TagSpecification.#" in unrecorded:
            unrecorded.remove("TagSpecification.#")
            members.update(TAG_SPECIFICATIONS)
        entry: dict = {"members": dict(sorted(members.items()))}
        lists = {query_name(member, spec) for member, spec in
                 (model["shapes"][request["shape"]].get("members", {}).items() if request else ())
                 if model["shapes"][spec["shape"]]["type"] == "list"}
        for path, prefix in RECORDED.get(operation, {}).items():
            if prefix is not None and prefix not in lists:
                raise ValueError(f"{operation}'s {path} is filled by {prefix}, which is not one of its lists")
        if operation in RECORDED:
            entry["emptyLists"] = dict(sorted(RECORDED[operation].items()))
        if unrecorded:
            entry["unrecorded"] = sorted(unrecorded)
        operations[operation] = entry
    return {
        "_source": {
            "generator": generator,
            "botocore": provenance,
            "wsdl": source["_source"]["wsdl"],
            "note": "Each Query member of an EC2 call the WSDL defines, with the path and type a CloudTrail record "
                    "writes it under; the lists a record writes {} when the request leaves them out; the members "
                    "it leaves out.",
        },
        "operations": operations,
    }


def validate(document: dict) -> list[str]:
    """Problems that would make Ec2CloudTrailEvents misplace a member."""
    problems = []
    for operation, entry in document["operations"].items():
        for name, member in entry["members"].items():
            if name.count("#") != member["path"].count("#"):
                problems.append(f"{operation}.{name} and its path {member['path']} index a different number of lists")
            if member["type"] not in {"string", "number", "boolean", "sensitive"}:
                problems.append(f"{operation}.{name} has type {member['type']}")
    missing = sorted(set(RECORDED) - set(document["operations"]))
    if missing:
        problems.append(f"RECORDED names calls the WSDL does not define: {missing}")
    return problems


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--check", action="store_true", help="exit 1 when the vendored file differs from a fresh generation")
    parser.add_argument("--botocore-data", type=Path, help="botocore data directory")
    parser.add_argument("--output", type=Path, default=OUTPUT, help=argparse.SUPPRESS)
    args = parser.parse_args(argv)

    data, provenance = resolve_botocore_data(args.botocore_data)
    document = build(load_model(data, MODEL), json.loads(SOURCE.read_text(encoding="utf-8")), provenance,
                     generator_name(__file__))
    problems = validate(document)
    for problem in problems:
        print(f"error: {problem}", file=sys.stderr)
    if problems:
        return 1
    fresh = render(document)
    if args.check:
        current = args.output.read_text(encoding="utf-8") if args.output.exists() else ""
        if strip_source(current) != strip_source(fresh):
            print(f"{args.output} is stale (generated from {provenance}).", file=sys.stderr)
            return 1
        return 0
    args.output.write_text(fresh, encoding="utf-8")
    shown = args.output.relative_to(REPO_ROOT) if args.output.is_relative_to(REPO_ROOT) else args.output
    print(f"wrote {shown} from {provenance}")
    return 0


if __name__ == "__main__":
    sys.exit(main())

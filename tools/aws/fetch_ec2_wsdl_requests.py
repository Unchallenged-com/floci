#!/usr/bin/env python3
"""Vendor the request types of the EC2 API's WSDL into tools/aws/sources/ec2-wsdl-requests.json, a source of
regen_ec2_cloudtrail_requests.py.

A CloudTrail record of an EC2 call writes the call's members in EC2's own schema rather than botocore's: a
DescribeInstances that names one instance is recorded as

    "requestParameters": {"instancesSet": {"items": [{"instanceId": "i-..."}]}, "filterSet": {}}

where the request sent InstanceId.1. Botocore does not carry those names. AWS's EC2 WSDL does, for the calls it
defines: each call's request type names its members as the records do (DescribeInstancesType's instancesSet, whose
item holds an instanceId, and filterSet, whose item holds a name and a valueSet), with each scalar's XML Schema
type. The WSDL AWS still serves is the 2014-02-01 API version's:

    https://s3.amazonaws.com/ec2-downloads/ec2.wsdl

This script copies, for every operation the WSDL defines, its request type as a tree: each element by its name,
a scalar as its XML Schema type (string, int, boolean, ...), a complex one as the tree of its elements, and a
repeated `item` element, the WSDL's list, under the name `item`. Nothing in the output is written by hand.

Run from anywhere in the repo:
    python3 tools/aws/fetch_ec2_wsdl_requests.py           # rewrite the vendored file from the WSDL
    python3 tools/aws/fetch_ec2_wsdl_requests.py --verify  # online: the file still says what the WSDL does
"""
from __future__ import annotations

import argparse
import json
import sys
import urllib.request
import xml.etree.ElementTree as ET
from datetime import datetime, timezone
from pathlib import Path

WSDL = "https://s3.amazonaws.com/ec2-downloads/ec2.wsdl"
REPO_ROOT = Path(__file__).resolve().parents[2]
OUTPUT = REPO_ROOT / "tools/aws/sources/ec2-wsdl-requests.json"

XS = "http://www.w3.org/2001/XMLSchema"
WSDL_NS = "http://schemas.xmlsoap.org/wsdl/"


def local(name: str) -> str:
    """A qualified name (tns:FooType, xs:string) without its prefix."""
    return name.split(":", 1)[-1]


def read_requests(wsdl: str) -> tuple[str, dict[str, dict]]:
    """The WSDL's target namespace, and each operation's request type as a tree of its elements."""
    root = ET.fromstring(wsdl)
    schema = root.find(f"{{{WSDL_NS}}}types/{{{XS}}}schema")
    if schema is None:
        raise ValueError(f"{WSDL} carries no XML schema: its layout changed")
    types = {complex_type.get("name"): complex_type for complex_type in schema.findall(f"{{{XS}}}complexType")}
    groups = {group.get("name"): group for group in schema.findall(f"{{{XS}}}group")}
    elements = {element.get("name"): local(element.get("type", ""))
                for element in schema.findall(f"{{{XS}}}element")}

    def tree(type_name: str, seen: tuple[str, ...]) -> dict:
        if type_name in seen:
            raise ValueError(f"{type_name} contains itself, which a request type does not")
        complex_type = types.get(type_name)
        if complex_type is None:
            raise ValueError(f"{type_name} is not a complex type of the WSDL")
        read: dict = {}
        for element in elements_of(complex_type):
            name = element.get("name")
            kind = element.get("type", "")
            read[name] = (tree(local(kind), seen + (type_name,)) if kind.startswith("tns:")
                          else local(kind) or "string")
        return read

    def elements_of(node: ET.Element) -> list[ET.Element]:
        """The elements `node` declares, those of a group it refers to (a choice of attributes) included."""
        found: list[ET.Element] = []
        for child in node:
            if child.tag == f"{{{XS}}}element":
                found.append(child)
            elif child.tag == f"{{{XS}}}group" and child.get("ref"):
                found.extend(elements_of(groups[local(child.get("ref"))]))
            else:
                found.extend(elements_of(child))
        return found

    operations: dict[str, dict] = {}
    for operation in root.findall(f"{{{WSDL_NS}}}portType/{{{WSDL_NS}}}operation"):
        name = operation.get("name")
        if name not in elements:
            raise ValueError(f"{name} has no request element in the WSDL")
        operations[name] = tree(elements[name], ())
    if not operations:
        raise ValueError(f"{WSDL} defines no operation: its layout changed")
    return root.get("targetNamespace", ""), dict(sorted(operations.items()))


def build(wsdl: str) -> dict:
    namespace, operations = read_requests(wsdl)
    return {
        "_source": {
            "wsdl": WSDL,
            "namespace": namespace,
            "fetcher": str(Path(__file__).resolve().relative_to(REPO_ROOT)),
            "retrieved": datetime.now(timezone.utc).strftime("%Y-%m-%d"),
            "note": "Each operation's request type as the WSDL defines it: an element by its name, a scalar as its "
                    "XML Schema type, a list's repeated element under item.",
        },
        "operations": operations,
    }


def fetch_url(url: str) -> str:
    request = urllib.request.Request(url, headers={"User-Agent": "floci-tools"})
    with urllib.request.urlopen(request, timeout=60) as response:
        return response.read().decode("utf-8")


def stale(vendored: dict, wsdl: str) -> bool:
    """Whether the WSDL now gives something other than the vendored file, its date aside."""
    built = build(wsdl)
    return vendored.get("operations") != built["operations"] or (
        vendored.get("_source", {}).get("namespace") != built["_source"]["namespace"])


def main(argv: list[str] | None = None, fetch=fetch_url) -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--verify", action="store_true", help="online: the vendored file matches the WSDL")
    args = parser.parse_args(argv)
    try:
        wsdl = fetch(WSDL)
    except OSError as e:
        print(f"error: could not read the EC2 WSDL ({e})", file=sys.stderr)
        return 2
    if args.verify:
        vendored = json.loads(OUTPUT.read_text(encoding="utf-8"))
        if stale(vendored, wsdl):
            print(f"error: {OUTPUT.relative_to(REPO_ROOT)} no longer says what {WSDL} does: run "
                  f"tools/aws/fetch_ec2_wsdl_requests.py and then make aws-data-sync", file=sys.stderr)
            return 1
        print(f"{OUTPUT.relative_to(REPO_ROOT)} matches {WSDL}")
        return 0
    built = build(wsdl)
    OUTPUT.write_text(json.dumps(built, indent=2) + "\n", encoding="utf-8")
    print(f"wrote {OUTPUT.relative_to(REPO_ROOT)} ({len(built['operations'])} operations)")
    return 0


if __name__ == "__main__":
    sys.exit(main())

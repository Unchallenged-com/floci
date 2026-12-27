"""Tests for regen_rpc_service_operations.

Run with: pytest tools/aws -q  (or: make aws-data-test)
"""
from __future__ import annotations

import json

import regen_rpc_service_operations as r


def model(api_version: str, *operations: str) -> dict:
    return {"metadata": {"apiVersion": api_version}, "operations": {name: {} for name in operations}}


def test_a_service_gets_every_operation_of_its_model():
    doc = r.build({"logs": model("2014-03-28", "PutLogEvents", "CreateLogGroup")}, "botocore test")

    assert doc == {
        "_source": {"generator": "tools/aws/regen_rpc_service_operations.py", "botocore": "botocore test"},
        "services": {"logs": {"operations": ["CreateLogGroup", "PutLogEvents"]}},
    }


def test_the_latest_api_version_is_read(tmp_path):
    for version, operations in (("2013-01-01", ("OldOperation",)), ("2014-03-28", ("PutLogEvents",))):
        directory = tmp_path / "logs" / version
        directory.mkdir(parents=True)
        (directory / "service-2.json").write_text(json.dumps(model(version, *operations)), encoding="utf-8")

    assert r.load_models(tmp_path)["logs"]["operations"] == {"PutLogEvents": {}}


def test_check_ignores_the_provenance_and_catches_a_changed_operation(tmp_path):
    data = tmp_path / "data"
    for name, botocore_model in r.SERVICES.items():
        directory = data / botocore_model / "2020-01-01"
        directory.mkdir(parents=True)
        (directory / "service-2.json").write_text(json.dumps(model("2020-01-01", f"{name.title()}Operation")),
                                                  encoding="utf-8")
    output = tmp_path / "rpc-service-operations.json"

    assert r.main(["--botocore-data", str(data), "--output", str(output)]) == 0
    assert r.main(["--check", "--botocore-data", str(data), "--output", str(output)]) == 0

    stale = json.loads(output.read_text(encoding="utf-8"))
    stale["_source"]["botocore"] = "another label"
    output.write_text(json.dumps(stale), encoding="utf-8")
    assert r.main(["--check", "--botocore-data", str(data), "--output", str(output)]) == 0

    stale["services"]["logs"]["operations"].append("Unlisted")
    output.write_text(json.dumps(stale), encoding="utf-8")
    assert r.main(["--check", "--botocore-data", str(data), "--output", str(output)]) == 1

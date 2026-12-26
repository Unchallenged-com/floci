#!/usr/bin/env python3
"""Regenerate src/main/resources/aws/json-error-message-members.json from botocore's models.

An awsJson 1.0 or 1.1 error body is "serialized identically to standard responses" (Smithy's awsJson1_0 and
awsJson1_1 protocol pages), and a structure's member "is serialized as a JSON property where the property name is the
same as the member name". A modeled error's message is therefore written under the name its error shape gives it,
`message` for most and `Message` for others, sometimes both in one service: DynamoDB's
`TransactionCanceledException` has `Message` where its `ResourceNotFoundException` has `message`.
An rpcv2Cbor error is serialized the same way, "identically to standard responses", each member under its own name
(Smithy's rpcv2Cbor protocol page). A restJson1 error's body is serialized "identically to a standard response" too,
but under the member's `jsonName` where it has one (Smithy's restJson1 protocol page; botocore's `locationName`):
API Gateway V2's `NotFoundException` has its member `Message` written as `message`.

The file keeps, by the `X-Amz-Target` prefix of every awsJson and rpcv2Cbor service botocore models (an rpcv2Cbor
request names its service by the same name, `/service/<name>/operation/<operation>`), and by its model's name and
credential scope for every restJson1 service, the error shapes whose message is written as `Message`, none for a
service whose every error writes `message`; every other error keeps `message`. A target prefix no model gives is a
service botocore no longer models in awsJson, as Athena, which botocore 1.44.17 moved to restJson1 with the same error
shapes: the file has no prefix for it, so Floci reads its errors from its restJson1 model. The models are located, in order, at `--botocore-data`,
the `local/aws/botocore` checkout, then the installed `botocore` package, which `requirements.txt` pins so CI
regenerates the same bytes.

Run from anywhere in the repo:
    python3 tools/aws/regen_json_error_message_members.py            # rewrite the vendored file in place
    python3 tools/aws/regen_json_error_message_members.py --check    # exit 1 when the vendored file is stale
"""
from __future__ import annotations

import argparse
import sys
from pathlib import Path

from regen_partitions import latest_version, resolve_botocore_data, strip_source
from regen_query_services import load_model, render

REPO_ROOT = Path(__file__).resolve().parents[2]
OUTPUT = REPO_ROOT / "src/main/resources/aws/json-error-message-members.json"


def protocols(model: dict) -> list[str]:
    """The protocols the model's service answers in."""
    metadata = model["metadata"]
    return metadata.get("protocols", [metadata.get("protocol")])


def is_targeted(model: dict) -> bool:
    """Whether the model's service answers in awsJson or rpcv2Cbor, alone or among others, under a target prefix."""
    return bool({"json", "smithy-rpc-v2-cbor"} & set(protocols(model))) and "targetPrefix" in model["metadata"]


def is_rest_json(model: dict) -> bool:
    """Whether the model's service answers in restJson1, alone or among others."""
    return "rest-json" in protocols(model)


def credential_scope(model: dict) -> str:
    """The credential scope the model's requests are signed for, as regen_rest_routes.py reads it."""
    metadata = model["metadata"]
    return metadata.get("signingName") or metadata["endpointPrefix"]


def capitalized_errors(model: dict, json_names: bool = False) -> list[str]:
    """The error shapes of the model whose message is written as `Message`: under its member's name, or, with
    `json_names`, under the `locationName` of a member bound to the body where it has one."""
    def written(name: str, member: dict) -> str | None:
        if not json_names:
            return name
        return None if "location" in member else member.get("locationName", name)

    return sorted(name for name, shape in model["shapes"].items()
                  if shape.get("exception")
                  and any(written(member_name, member) == "Message"
                          for member_name, member in shape.get("members", {}).items()))


def build(models: dict[str, dict], provenance: str) -> dict:
    """The vendored document from the latest model of each botocore service, by its name."""
    services: dict[str, list[str]] = {}
    rest_json: dict[str, dict] = {}
    for name in sorted(models):
        model = models[name]
        if is_targeted(model):
            prefix = model["metadata"]["targetPrefix"]
            services[prefix] = sorted(set(services.get(prefix, [])) | set(capitalized_errors(model)))
        if is_rest_json(model):
            rest_json[name] = {
                "credentialScope": credential_scope(model),
                "errors": capitalized_errors(model, json_names=True),
            }
    return {
        "_source": {
            "generator": "tools/aws/regen_json_error_message_members.py",
            "botocore": provenance,
        },
        "services": dict(sorted(services.items())),
        "restJsonModels": rest_json,
    }


def load_models(data: Path) -> dict[str, dict]:
    """The latest model of every service botocore ships, by its name."""
    models = {}
    for directory in sorted(path for path in data.iterdir() if path.is_dir()):
        version = latest_version(directory)
        if version is not None:
            models[directory.name] = load_model(version)
    return models


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--check", action="store_true", help="exit 1 when the vendored file differs from a fresh generation")
    parser.add_argument("--botocore-data", type=Path, help="botocore data directory")
    parser.add_argument("--output", type=Path, default=OUTPUT, help=argparse.SUPPRESS)
    args = parser.parse_args(argv)

    data, provenance = resolve_botocore_data(args.botocore_data)
    fresh = render(build(load_models(data), provenance))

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

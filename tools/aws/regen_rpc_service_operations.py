#!/usr/bin/env python3
"""Regenerate src/main/resources/aws/rpc-service-operations.json from botocore's models.

AWS's front end answers a call naming an operation its service does not have before it reads the
call's credentials, signed or not and whatever key signs it, as CloudWatch and CloudWatch Logs
answered on 2026-12-23 (`UnknownOperationFilter`). Telling such a call from one Floci does not
implement yet takes every operation of the service's model. CloudWatch's are in query-services.json,
with its Query API; this file keeps those of the services without one, read from their latest
botocore model, located as `regen_query_services` locates it.

Run from anywhere in the repo:
    python3 tools/aws/regen_rpc_service_operations.py            # rewrite the vendored file in place
    python3 tools/aws/regen_rpc_service_operations.py --check    # exit 1 when the vendored file is stale
"""
from __future__ import annotations

import argparse
import sys
from pathlib import Path

from regen_partitions import resolve_botocore_data, strip_source
from regen_query_services import latest_model_dir, load_model, render

REPO_ROOT = Path(__file__).resolve().parents[2]
OUTPUT = REPO_ROOT / "src/main/resources/aws/rpc-service-operations.json"

# Floci's service name, as the credential scope names it, and the botocore model it serves.
SERVICES: dict[str, str] = {
    "logs": "logs",
}


def build(models: dict[str, dict], provenance: str) -> dict:
    """The vendored document from each service's latest model."""
    return {
        "_source": {
            "generator": "tools/aws/regen_rpc_service_operations.py",
            "botocore": provenance,
        },
        "services": {name: {"operations": sorted(models[name]["operations"])} for name in sorted(models)},
    }


def load_models(data: Path) -> dict[str, dict]:
    return {name: load_model(latest_model_dir(data, model)) for name, model in SERVICES.items()}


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

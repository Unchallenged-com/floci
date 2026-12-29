#!/usr/bin/env python3
"""Vendor what the Amazon Kinesis Data Streams, Amazon Data Firehose, Amazon SQS and Amazon SNS guides say a caller needs
of the customer managed key its stream, queue or topic is encrypted with into
tools/aws/sources/data-key-permissions.json, a source of the IAM tables.

Each of those services asks AWS KMS for a data key, or to decrypt one, as the caller writing or reading the resource,
and neither the Service Reference nor botocore says so. Each guide does:

    Your Kinesis stream producers must have the kms:GenerateDataKey permission.

    https://docs.aws.amazon.com/streams/latest/dev/permissions-user-key-KMS.md

    To successfully use CUSTOMER_MANAGED_CMK, both the caller's IAM policy and the KMS key policy must allow
    kms:GenerateDataKey and kms:Decrypt operations. Firehose validates these permissions when you call PutRecord or
    PutRecordBatch with CUSTOMER_MANAGED_CMK encryption.

    https://docs.aws.amazon.com/firehose/latest/dev/encryption.md

    Therefore, the producer must have the kms:Decrypt and kms:GenerateDataKey permissions for the KMS key.

    https://docs.aws.amazon.com/AWSSimpleQueueService/latest/SQSDeveloperGuide/sqs-key-management.md

    The publisher must have the kms:GenerateDataKey* and kms:Decrypt permissions for the AWS KMS key.

    https://docs.aws.amazon.com/sns/latest/dg/sns-key-management.md

This script copies, by the namespace of each guide's service:

- each caller the guide names (a producer, a consumer, a publisher, the caller of the operations it names), with the
  sentence naming the AWS KMS actions it needs and either the example IAM policy following it, its AWS KMS actions and
  the actions of the service it allows beside them, or the operations the sentence names;
- the encryption context the service sends, where the guide gives it: its key and the ARN its value is, or the
  sentence saying it is not to be relied on;
- the guide's sentence on the AWS managed key, where it gives one.

A page in any other form is refused, so a reworded page fails rather than dropping a check. Nothing in the output is
written by hand.

Run from anywhere in the repo:
    python3 tools/aws/fetch_data_key_permissions.py           # rewrite the vendored file
    python3 tools/aws/fetch_data_key_permissions.py --verify  # online: the file still says what the pages do
"""
from __future__ import annotations

import json
import re
import sys
from datetime import datetime, timezone
from pathlib import Path

import vendored_sources
from fetch_eks_conditions import fetch_url

PAGES = {
    "kinesis": "https://docs.aws.amazon.com/streams/latest/dev/permissions-user-key-KMS.md",
    "firehose": "https://docs.aws.amazon.com/firehose/latest/dev/encryption.md",
    "sqs": "https://docs.aws.amazon.com/AWSSimpleQueueService/latest/SQSDeveloperGuide/sqs-key-management.md",
    "sns": "https://docs.aws.amazon.com/sns/latest/dg/sns-key-management.md",
}
SOURCES = tuple(PAGES.values())
REPO_ROOT = Path(__file__).resolve().parents[2]
OUTPUT = REPO_ROOT / "tools/aws/sources/data-key-permissions.json"
# What --verify compares, the file's date aside.
FIELDS = ("services",)

LINK_RE = re.compile(r"\[(?P<text>[^\]]*)\]\([^)]*\)")
HEADING_RE = re.compile(r"^#{2,3} (?P<heading>.+)$", re.M)
BLOCK_RE = re.compile(r"```json\n(?P<body>.*?)```", re.S | re.I)
KMS_ACTION = r"`kms:[A-Z][A-Za-z]+\*?`"
# A caller's sentence: "Your Kinesis stream consumers must have the `kms:Decrypt` permission", "Therefore, the
# producer must have the `kms:Decrypt` and `kms:GenerateDataKey` permissions for the KMS key" (SQS), "The publisher
# must have the `kms:GenerateDataKey*` and `kms:Decrypt` permissions for the AWS KMS key" (SNS).
CALLER_RE = re.compile(r"(?:^|(?<=\. ))(?:Your [A-Za-z ]+? (?P<callers>producers|consumers)|(?:Therefore, the|The) "
                       r"(?P<caller>producer|consumer|publisher)) must have the "
                       r"(?P<actions>" + KMS_ACTION + r"(?: and " + KMS_ACTION + r")?) permissions?\b[^.]*\.", re.M)
# Firehose's sentences: the key type, the actions, and the operations they are checked on.
OPERATIONS_RE = re.compile(r"To successfully use `(?P<keyType>[A-Z_]+)`, both the caller's IAM policy and the KMS key "
                           r"policy must allow (?P<actions>" + KMS_ACTION + r"(?: and " + KMS_ACTION + r")?) "
                           r"operations\. Firehose validates these permissions when you call "
                           r"(?P<operations>[A-Z][A-Za-z]+(?: or [A-Z][A-Za-z]+)*) with `(?P=keyType)` encryption\.")
CONTEXT_RE = re.compile(r"Kinesis Data Streams uses the stream ARN as the encryption context in all AWS KMS calls\.")
CONTEXT_PAIR_RE = re.compile(r'"encryptionContext": \{\s*"(?P<key>[a-z0-9-]+:[a-z0-9-]+:[a-z]+)": "(?P<arn>arn:[^"]+)"')
OPAQUE_RE = re.compile(r"Your application should not make any assumptions about the format or content of the "
                       r"encryption context set by the Firehose service\.")
MANAGED_RE = re.compile(r"The use of the default service key for encryption does not require application of custom IAM "
                        r"permissions\.|The policy for this KMS key includes permissions for all principals in the "
                        r"account \(that are authorized to use Amazon SQS\) to use encrypted queues\.")


def _actions(said: str) -> list[str]:
    return re.findall(r"kms:[A-Z][A-Za-z]+\*?", said)


def _sections(page: str) -> list[tuple[str, str]]:
    """Each section of the page under a heading, with its heading."""
    headings = list(HEADING_RE.finditer(page))
    return [(heading.group("heading").strip(), page[heading.end():headings[index + 1].start()
                                                  if index + 1 < len(headings) else len(page)])
            for index, heading in enumerate(headings)]


def _policy(block: str) -> dict:
    """An example policy, its `{{placeholders}}` as their names."""
    return json.loads(re.sub(r"\{\{([^}]*)\}\}", r"\1", block))


def _caller_shaped(namespace: str, block: str) -> bool:
    """Whether an example policy grants a caller (it names no principal) AWS KMS actions and the service's own."""
    try:
        statements = _policy(block).get("Statement") or []
    except json.JSONDecodeError:
        return False
    actions = [str(action) for statement in statements if "Principal" not in statement
               for action in statement.get("Action") or []]
    return any(action.startswith("kms:") for action in actions) \
        and any(action.startswith(namespace + ":") for action in actions)


def _example(namespace: str, url: str, heading: str, body: str) -> tuple[list[str], list[str]]:
    """The AWS KMS actions and the actions of `namespace` of the one example IAM policy of a section: a statement
    allowing AWS KMS actions alone and one allowing the service's actions alone, naming no principal."""
    blocks = BLOCK_RE.findall(body)
    if len(blocks) != 1:
        raise ValueError(f"{url} gives {len(blocks)} example policies under '{heading}', not one: its layout changed")
    policy = _policy(blocks[0])
    statements = policy.get("Statement") or []
    kms = [statement for statement in statements if all(str(action).startswith("kms:")
                                                         for action in statement.get("Action") or [])]
    own = [statement for statement in statements if all(str(action).startswith(namespace + ":")
                                                         for action in statement.get("Action") or [])]
    if len(statements) != 2 or len(kms) != 1 or len(own) != 1 \
            or any("Principal" in statement or statement.get("Effect") != "Allow" for statement in statements):
        raise ValueError(f"{url} gives under '{heading}' a policy that is not a caller's AWS KMS actions beside its "
                         f"{namespace} actions: its layout changed")
    return list(kms[0]["Action"]), list(own[0]["Action"])


def _service(namespace: str, raw: str) -> dict:
    url = PAGES[namespace]
    page = LINK_RE.sub(lambda link: link.group("text"), raw).replace("\\_", "_")
    callers = []
    for heading, body in _sections(page):
        said = list(CALLER_RE.finditer(body))
        if not said:
            if any(_caller_shaped(namespace, block) for block in BLOCK_RE.findall(body)):
                raise ValueError(f"{url} gives under '{heading}' an example allowing AWS KMS actions, and names no "
                                 f"caller needing them: its wording changed")
            continue
        if len(said) != 1:
            raise ValueError(f"{url} names {len(said)} callers under '{heading}', not one: its wording changed")
        kms, actions = _example(namespace, url, heading, body)
        if sorted(_actions(said[0].group("actions"))) != sorted(kms):
            raise ValueError(f"{url} names under '{heading}' other AWS KMS actions than its example allows")
        caller = said[0].group("callers") or said[0].group("caller")
        callers.append({"caller": caller.rstrip("s"), "heading": heading, "sentence": said[0].group(0),
                        "kms": kms, "actions": actions})
    for match in OPERATIONS_RE.finditer(page):
        callers.append({"caller": "caller", "keyType": match.group("keyType"), "sentence": match.group(0),
                        "kms": _actions(match.group("actions")), "operations": match.group("operations").split(" or ")})
    if not callers:
        raise ValueError(f"{url} names no caller needing AWS KMS actions: its wording changed")
    found: dict = {"page": url, "callers": callers}
    context = list(CONTEXT_RE.finditer(page))
    pairs = list(CONTEXT_PAIR_RE.finditer(page))
    if context or pairs:
        if len(context) != 1 or len(pairs) != 1:
            raise ValueError(f"{url} gives its encryption context {len(context)} times and {len(pairs)} pairs, not "
                             f"one: its wording changed")
        found["context"] = {"key": pairs[0].group("key"), "arn": pairs[0].group("arn"),
                            "sentence": context[0].group(0)}
    opaque = list(OPAQUE_RE.finditer(page))
    if opaque:
        found["context"] = {"opaque": opaque[0].group(0)}
    managed = list(MANAGED_RE.finditer(page))
    if managed:
        found["managedKey"] = managed[0].group(0)
    return found


def build(fetch) -> dict:
    return {
        "_source": {
            "pages": list(SOURCES),
            "fetcher": str(Path(__file__).resolve().relative_to(REPO_ROOT)),
            "retrieved": datetime.now(timezone.utc).strftime("%Y-%m-%d"),
            "note": "Each guide's sentences on what a caller writing or reading a resource encrypted under a customer "
                    "managed key needs of AWS KMS, with the example IAM policy each gives, the encryption context the "
                    "service sends where the guide says, and its sentence on the AWS managed key, as they stand, "
                    "their links as text.",
        },
        "services": {namespace: _service(namespace, fetch(url)) for namespace, url in PAGES.items()},
    }


def fetch_all(fetch=fetch_url) -> dict[str, str]:
    """The pages, by URL."""
    return {url: fetch(url) for url in SOURCES}


def stale(vendored: dict, pages: dict[str, str]) -> bool:
    """Whether the pages now give something other than the vendored file, its date aside."""
    return vendored_sources.stale(vendored, build(pages.__getitem__), FIELDS)


def main(argv: list[str] | None = None, fetch=fetch_url) -> int:
    return vendored_sources.run(argv, __doc__, __file__, OUTPUT, SOURCES, FIELDS, fetch, build,
                                "the Kinesis Data Streams, Firehose, SQS and SNS guides", "iam-authorized-actions-sync",
                                lambda built: f"{sum(len(each['callers']) for each in built['services'].values())} "
                                              f"callers")


if __name__ == "__main__":
    sys.exit(main())

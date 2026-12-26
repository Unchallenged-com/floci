#!/usr/bin/env python3
"""Vendor what the AWS Organizations user guide and API reference say `organizations:PolicyType` holds into
tools/aws/sources/organizations-condition-keys.json, a source of the request condition key table.

AWS's Service Reference gives `organizations:PolicyType` to every action that interacts with Organizations policies,
without saying where a request carries it. Only the requests of EnablePolicyType, DisablePolicyType and the effective
policy actions hold a member named as the key is (`PolicyType`). The Organizations user guide's section on the key
says what it holds:

    organizations:PolicyType - You can use this condition key to restrict the Organizations policy-related API
    operations to work on only Organizations policies of the specified type. ...
    However, if the user performs an operation that takes a policy argument, the operation is allowed only if the
    specified policy is a tagging policy.

    https://docs.aws.amazon.com/organizations/latest/userguide/orgs_permissions_overview.html

and the Organizations API reference's page on each such action gives the request parameter naming a policy's type in
the same words:

    Type    The type of policy to create.                                            (CreatePolicy)
    Filter  Specifies the type of policy that you want to include in the response.  (ListPolicies)

    https://docs.aws.amazon.com/organizations/latest/APIReference/API_CreatePolicy.html

This script reads the actions the Service Reference gives the key to, then each one's API reference page, and copies
the guide's two sentences and, for each action whose request names a policy's type in a parameter not named as the key
is, the parameter with its sentence, each as it stands. Nothing in the output is written by hand;
regen_request_condition_keys.py reads it to read the key from that parameter, and from the policy an operation takes
as its argument (`stored`), which the request names by its ID.

Run from anywhere in the repo:
    python3 tools/aws/fetch_organizations_conditions.py           # rewrite the vendored file from the pages
    python3 tools/aws/fetch_organizations_conditions.py --verify  # online: the file still says what the pages do
"""
from __future__ import annotations

import json
import re
import sys
from datetime import datetime, timezone
from pathlib import Path

import vendored_sources
from fetch_bedrock_guardrail_conditions import first_sentence
from fetch_eks_conditions import fetch_url, text

KEY = "organizations:PolicyType"
GUIDE_PAGE = "https://docs.aws.amazon.com/organizations/latest/userguide/orgs_permissions_overview.html"
REFERENCE = "https://servicereference.us-east-1.amazonaws.com/v1/organizations/organizations.json"
API_PAGE = "https://docs.aws.amazon.com/organizations/latest/APIReference/API_{}.html"
REPO_ROOT = Path(__file__).resolve().parents[2]
OUTPUT = REPO_ROOT / "tools/aws/sources/organizations-condition-keys.json"
# What --verify compares, the file's date aside.
FIELDS = ("keys",)

# The guide's sentence on what the key restricts: the operations on the policies of the type it names.
RESTRICTS_RE = re.compile(r"You can use this condition key to restrict the Organizations (?P<stored>[a-z]+)-related "
                          r"API operations to work on only Organizations [a-z]+ of the specified type\.")
# The guide's sentence on an operation taking a policy: the key holds the type of the policy it specifies.
ARGUMENT_RE = re.compile(r"if the user performs an operation that takes a (?P<stored>[a-z]+) argument, the operation "
                         r"is allowed only if the specified (?P=stored) is a [a-z]+ (?P=stored)\.")
# A request parameter of an API reference page, by the operation and the name it gives, with what it says of it.
PARAMETER_RE = re.compile(r'<dt id="organizations-(?P<operation>[A-Za-z]+)-request-(?P<name>[A-Za-z]+)">.*?</dt>'
                          r'\s*<dd>(?P<said>.*?)</dd>', re.S)
# A parameter naming the type of the policy the operation works on, in the words of the guide's "specified type".
TYPE_PARAMETER_RE = re.compile(r"^(?:Specifies the|The) type of (?P<stored>[a-z]+)\b")


def operations(reference: str) -> list[str]:
    """The actions the Service Reference gives the key to, by name."""
    found = sorted(action["Name"] for action in json.loads(reference)["Actions"]
                   if KEY in (action.get("ActionConditionKeys") or ()))
    if not found:
        raise ValueError(f"{REFERENCE} gives no action {KEY}: its layout changed")
    return found


def sources(fetch) -> dict[str, str]:
    """The guide, the Service Reference and the API reference page of each action it gives the key to."""
    read = {GUIDE_PAGE: fetch(GUIDE_PAGE), REFERENCE: fetch(REFERENCE)}
    for operation in operations(read[REFERENCE]):
        read[API_PAGE.format(operation)] = fetch(API_PAGE.format(operation))
    return read


def guide_section(page: str) -> str:
    """The text of the guide's list item on the key."""
    start = page.find(f'<code class="code">{KEY}</code>')
    end = page.find('</li><li class="listitem">\n                    <p><code class="code">', start + 1)
    if start < 0:
        raise ValueError(f"{GUIDE_PAGE} has no section on {KEY}: its layout changed")
    return re.sub(r"\s+", " ", text(page[start:end if end > start else len(page)]))


def build(fetch) -> dict:
    section = guide_section(fetch(GUIDE_PAGE))
    restricts, argument = RESTRICTS_RE.search(section), ARGUMENT_RE.search(section)
    if restricts is None or argument is None or restricts.group("stored") != argument.group("stored"):
        raise ValueError(f"{GUIDE_PAGE} no longer says {KEY} restricts operations to the policies of the specified "
                         f"type, nor holds the type of the policy an operation takes: its layout changed")
    stored = argument.group("stored")
    keys = []
    name = KEY.split(":", 1)[1]
    for operation in operations(fetch(REFERENCE)):
        page = API_PAGE.format(operation)
        parameters = [(found.group("name"), first_sentence(found.group("said")))
                      for found in PARAMETER_RE.finditer(fetch(page)) if found.group("operation") == operation]
        if not parameters:
            raise ValueError(f"{page} gives no request parameters: its layout changed")
        typed = [(member, said) for member, said in parameters
                 if (found := TYPE_PARAMETER_RE.match(said)) and found.group("stored") == stored]
        if len(typed) > 1:
            raise ValueError(f"{page} gives {len(typed)} parameters as the type of {stored}, not one: its layout "
                             f"changed")
        if typed and typed[0][0].lower() != name.lower():
            keys.append({"key": KEY, "operation": operation, "member": typed[0][0], "guide": restricts.group(0),
                         "memberSentence": typed[0][1]})
    keys.append({"key": KEY, "stored": stored, "guide": argument.group(0)})
    return {
        "_source": {
            "pages": [GUIDE_PAGE, REFERENCE, API_PAGE.format("<Operation>")],
            "fetcher": str(Path(__file__).resolve().relative_to(REPO_ROOT)),
            "retrieved": datetime.now(timezone.utc).strftime("%Y-%m-%d"),
            "note": f"The Organizations user guide's sentences on what {KEY} holds, and, for each action the Service "
                    f"Reference gives it to whose request names the type of a policy in a parameter not named as the "
                    f"key is, the parameter the API reference gives with its sentence; and the policy the key is read "
                    f"from where the operation takes one as its argument, each copied as it stands.",
        },
        "keys": keys,
    }


def stale(vendored: dict, pages: dict[str, str]) -> bool:
    """Whether the pages now give something other than the vendored file, its date aside: what
    regen_request_condition_keys.py --verify asks of every condition source."""
    return vendored_sources.stale(vendored, build(pages.__getitem__), FIELDS)


def main(argv: list[str] | None = None, fetch=fetch_url) -> int:
    return vendored_sources.run(argv, __doc__, __file__, OUTPUT, sources, FIELDS, fetch, build,
                                "the Organizations user guide, the Service Reference and the Organizations API "
                                "reference", "request-condition-keys-sync", lambda built: f"{len(built['keys'])} keys")


if __name__ == "__main__":
    sys.exit(main())

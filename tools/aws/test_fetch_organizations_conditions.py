#!/usr/bin/env python3
"""Tests for fetch_organizations_conditions.py, on pages in the Organizations user guide's, the Service Reference's
and the Organizations API reference's markup."""
from __future__ import annotations

import json

import pytest

import fetch_organizations_conditions as f

RESTRICTS = ("You can use this condition key to restrict the Organizations policy-related API operations to work on "
             "only Organizations policies of the specified type.")
ARGUMENT = ("if the user performs an operation that takes a policy argument, the operation is allowed only if the "
            "specified policy is a tagging policy.")


def guide(restricts: str = RESTRICTS, argument: str = ARGUMENT) -> str:
    return ('<ul><li class="listitem">\n                    <p><code class="code">aws:PrincipalOrgPaths</code> - '
            'A path.</p></li><li class="listitem">\n                    <p><code class="code">'
            f'organizations:PolicyType</code> - {restricts} You can apply this condition key to any policy '
            'statement.</p><p>For example, the following example policy allows the user to perform any Organizations '
            f'operation. However, {argument} The operation fails otherwise.</p>'
            '</li><li class="listitem">\n                    <p><code class="code">organizations:ServicePrincipal'
            '</code> - Available as a condition.</p></li></ul>')


def reference(*actions: str) -> str:
    return json.dumps({"Actions": [{"Name": "AttachPolicy", "ActionConditionKeys": ["organizations:PolicyType"]},
                                   {"Name": "DescribeOrganization"},
                                   *({"Name": action, "ActionConditionKeys": ["organizations:PolicyType"]}
                                     for action in actions)]})


def parameter(operation: str, name: str, said: str) -> str:
    return (f'<dt id="organizations-{operation}-request-{name}"><span class="term"><b>{name}</b></span></dt>\n'
            f"<dd><p>{said}</p><p>Type: String</p></dd>")


API = {
    "AttachPolicy": parameter("AttachPolicy", "PolicyId", "ID for the policy that you want to attach to the target.")
    + parameter("AttachPolicy", "TargetId", "ID for the root, OU, or account that you want to attach the policy to."),
    "CreatePolicy": parameter("CreatePolicy", "Name", "The friendly name to assign to the policy.")
    + parameter("CreatePolicy", "Type", "The type of policy to create. You can specify one of the following values:"),
    "EnablePolicyType": parameter("EnablePolicyType", "PolicyType", "The policy type that you want to enable."),
    "ListPolicies": parameter("ListPolicies", "Filter",
                              "Specifies the type of policy that you want to include in the response."),
}


def pages(guide_page: str | None = None, api: dict[str, str] | None = None):
    read = {f.GUIDE_PAGE: guide() if guide_page is None else guide_page,
            f.REFERENCE: reference("CreatePolicy", "EnablePolicyType", "ListPolicies")}
    read.update({f.API_PAGE.format(operation): page for operation, page in (API if api is None else api).items()})
    return read


def test_the_type_a_request_names_and_the_policy_an_operation_takes_are_read():
    assert f.build(pages().__getitem__)["keys"] == [
        {"key": "organizations:PolicyType", "operation": "CreatePolicy", "member": "Type", "guide": RESTRICTS,
         "memberSentence": "The type of policy to create. You can specify one of the following values:"},
        {"key": "organizations:PolicyType", "operation": "ListPolicies", "member": "Filter", "guide": RESTRICTS,
         "memberSentence": "Specifies the type of policy that you want to include in the response."},
        {"key": "organizations:PolicyType", "stored": "policy", "guide": ARGUMENT}]


def test_the_sources_are_the_api_pages_of_the_actions_the_reference_gives_the_key_to():
    fetched = pages()
    assert f.sources(fetched.__getitem__) == fetched


def test_a_page_whose_layout_changed_is_refused():
    with pytest.raises(ValueError, match="has no section"):
        f.build(pages(guide_page="<p>Nothing</p>").__getitem__)
    with pytest.raises(ValueError, match="no longer says"):
        f.build(pages(guide(argument=ARGUMENT.replace("takes a policy argument", "names a policy"))).__getitem__)
    with pytest.raises(ValueError, match="gives no request parameters"):
        f.build(pages(api={**API, "ListPolicies": ""}).__getitem__)
    with pytest.raises(ValueError, match="2 parameters as the type of policy"):
        f.build(pages(api={**API, "ListPolicies": API["ListPolicies"] + parameter(
            "ListPolicies", "Kind", "The type of policy listed.")}).__getitem__)
    with pytest.raises(ValueError, match="gives no action"):
        f.operations(json.dumps({"Actions": [{"Name": "DescribeOrganization"}]}))


def test_the_file_is_stale_when_the_pages_say_something_else():
    vendored = f.build(pages().__getitem__)
    assert not f.stale(vendored, pages())
    assert f.stale(vendored, pages(api={**API, "CreatePolicy": API["CreatePolicy"].replace("to create", "to make")}))

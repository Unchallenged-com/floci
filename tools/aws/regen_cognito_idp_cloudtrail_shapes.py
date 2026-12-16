#!/usr/bin/env python3
"""Regenerate src/main/resources/aws/cognito-idp-cloudtrail-shapes.json from botocore's Cognito user pools model.

CloudTrail records Amazon Cognito user pools' API calls, and `CognitoCloudTrailEvents` writes each record's
`requestParameters` and `responseElements` from the call's request and result. The file is
`request_shapes.build`'s, as CloudWatch Logs's (`regen_logs_cloudtrail_shapes.py`): each operation's
input shape, its result shape, every shape they reach with its type and the `sensitive` flag, and every
error the service models, from the code it answers with to its shape's name.

Only the management events Floci serves are recorded (`regen_cloudtrail_events.py`), so only those
operations' shapes are vendored (`OPERATIONS`).

The model is a JSON one. Beside the shape a member names, a deprecation says nothing of how a record
names, types or redacts it, nor does `box`, which only says the member has no default value. Any other
member trait stops the generation.

The model is botocore's `cognito-idp/2016-04-18/` (Apache-2.0, https://github.com/boto/botocore), located, in
order, at `--botocore-data`, the `local/aws/botocore` checkout, then the installed `botocore`
package, which `requirements.txt` pins so CI regenerates the same bytes.

Run from anywhere in the repo:
    python3 tools/aws/regen_cognito_idp_cloudtrail_shapes.py            # rewrite the vendored file in place
    python3 tools/aws/regen_cognito_idp_cloudtrail_shapes.py --check    # exit 1 when the vendored file is stale
"""
from __future__ import annotations

import sys
from pathlib import Path

import request_shapes
from request_shapes import REPO_ROOT

OUTPUT = REPO_ROOT / "src/main/resources/aws/cognito-idp-cloudtrail-shapes.json"
MODEL = Path("cognito-idp/2016-04-18")

# The Cognito user pools management events Floci serves (CognitoJsonHandler), whose shapes are vendored.
OPERATIONS = (
    "AddCustomAttributes", "AddUserPoolClientSecret", "AdminAddUserToGroup", "AdminConfirmSignUp",
    "AdminCreateUser", "AdminDeleteSoftwareToken", "AdminDeleteUser", "AdminDeleteUserAttributes",
    "AdminDisableUser", "AdminEnableUser", "AdminGetUser", "AdminInitiateAuth", "AdminLinkProviderForUser",
    "AdminListDevices", "AdminListGroupsForUser", "AdminListUserAuthEvents", "AdminRemoveUserFromGroup",
    "AdminResetUserPassword", "AdminRespondToAuthChallenge", "AdminSetUserMFAPreference",
    "AdminSetUserPassword", "AdminUpdateAuthEventFeedback", "AdminUpdateUserAttributes",
    "AdminUserGlobalSignOut", "AssociateSoftwareToken", "ChangePassword", "ConfirmForgotPassword",
    "ConfirmSignUp", "CreateGroup", "CreateIdentityProvider", "CreateManagedLoginBranding",
    "CreateResourceServer", "CreateUserPool", "CreateUserPoolClient", "CreateUserPoolDomain",
    "DeleteGroup", "DeleteIdentityProvider", "DeleteManagedLoginBranding", "DeleteResourceServer",
    "DeleteUser", "DeleteUserAttributes", "DeleteUserPool", "DeleteUserPoolClient",
    "DeleteUserPoolClientSecret", "DeleteUserPoolDomain", "DescribeIdentityProvider",
    "DescribeManagedLoginBranding", "DescribeManagedLoginBrandingByClient", "DescribeResourceServer",
    "DescribeUserPool", "DescribeUserPoolClient", "DescribeUserPoolDomain", "ForgotPassword", "GetGroup",
    "GetLogDeliveryConfiguration", "GetTokensFromRefreshToken", "GetUser",
    "GetUserAttributeVerificationCode", "GetUserPoolMfaConfig", "GlobalSignOut", "InitiateAuth",
    "ListGroups", "ListIdentityProviders", "ListResourceServers", "ListTagsForResource",
    "ListUserPoolClientSecrets", "ListUserPoolClients", "ListUserPools", "ListUsers", "ListUsersInGroup",
    "ResendConfirmationCode", "RespondToAuthChallenge", "RevokeToken", "SetLogDeliveryConfiguration",
    "SetUserMFAPreference", "SetUserPoolMfaConfig", "SignUp", "TagResource", "UntagResource",
    "UpdateAuthEventFeedback", "UpdateGroup", "UpdateIdentityProvider", "UpdateManagedLoginBranding",
    "UpdateResourceServer", "UpdateUserAttributes", "UpdateUserPool", "UpdateUserPoolClient",
    "UpdateUserPoolDomain", "VerifySoftwareToken", "VerifyUserAttribute",
)

MEMBER_TRAITS = {"shape", "documentation", "deprecated", "deprecatedMessage", "box"}
readable = request_shapes.record_check(MEMBER_TRAITS)


def main(argv: list[str] | None = None) -> int:
    return request_shapes.main(argv, script=__file__, model=MODEL, output=OUTPUT, description=__doc__,
                               results=True, sensitive=True, errors=True, check=readable, subset=OPERATIONS)


if __name__ == "__main__":
    sys.exit(main())

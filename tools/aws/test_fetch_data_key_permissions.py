"""Tests for fetch_data_key_permissions.py."""
import json

import pytest

import fetch_data_key_permissions as f

PRODUCER = "Your Kinesis stream producers must have the `kms:GenerateDataKey` permission."
CONSUMER = "Your Kinesis stream consumers must have the `kms:Decrypt` permission."
MANAGED = "The use of the default service key for encryption does not require application of custom IAM permissions."
CONTEXT = "Kinesis Data Streams uses the stream ARN as the encryption context in all AWS KMS calls."


def _policy(kms, own):
    return ("------\n#### [ JSON ]\n\n****  \n\n```json\n" + json.dumps({
        "Version": "2012-10-17",
        "Statement": [{"Effect": "Allow", "Action": kms, "Resource": "arn:aws:kms:{{region}}:{{account}}:key/1"},
                      {"Effect": "Allow", "Action": own, "Resource": "arn:aws:kinesis:*:{{account}}:stream/*"}]},
        indent=2) + "\n```\n")


CONSUMER_POLICY = _policy(["kms:Decrypt"], ["kinesis:GetRecords", "kinesis:DescribeStream"])
KINESIS = f"""## Permissions

{MANAGED}

### Example producer permissions

The [producer](https://docs.aws.amazon.com/p) writes. {PRODUCER}

{_policy(["kms:GenerateDataKey"], ["kinesis:PutRecord", "kinesis:PutRecords"])}
### Example consumer permissions

{CONSUMER}

{CONSUMER_POLICY}
## Encryption context

{CONTEXT}

```
"encryptionContext": {{
    "aws:kinesis:arn": "arn:aws:kinesis:{{{{region}}}}:{{{{account-id}}}}:stream/{{{{stream-name}}}}"
}}
```
"""
FIREHOSE_CALLER = ("To successfully use `CUSTOMER_MANAGED_CMK`, both the caller's IAM policy and the KMS key policy "
                   "must allow `kms:GenerateDataKey` and `kms:Decrypt` operations. Firehose validates these "
                   "permissions when you call PutRecord or PutRecordBatch with `CUSTOMER_MANAGED_CMK` encryption.")
OPAQUE = ("Your application should not make any assumptions about the format or content of the encryption context set "
          "by the Firehose service.")
FIREHOSE = f"""## Server-side encryption

{FIREHOSE_CALLER}

{OPAQUE}
"""
PAGES = {f.PAGES["kinesis"]: KINESIS, f.PAGES["firehose"]: FIREHOSE}


def test_each_caller_is_copied_with_its_example_policy_or_the_operations_its_sentence_names():
    built = f.build(PAGES.__getitem__)["services"]
    assert [(caller["caller"], caller["kms"], caller["actions"]) for caller in built["kinesis"]["callers"]] == [
        ("producer", ["kms:GenerateDataKey"], ["kinesis:PutRecord", "kinesis:PutRecords"]),
        ("consumer", ["kms:Decrypt"], ["kinesis:GetRecords", "kinesis:DescribeStream"])]
    assert built["kinesis"]["callers"][0]["sentence"] == PRODUCER
    assert built["kinesis"]["managedKey"] == MANAGED
    assert built["kinesis"]["context"] == {
        "key": "aws:kinesis:arn", "arn": "arn:aws:kinesis:{{region}}:{{account-id}}:stream/{{stream-name}}",
        "sentence": CONTEXT}
    assert built["firehose"]["callers"] == [{
        "caller": "caller", "keyType": "CUSTOMER_MANAGED_CMK", "sentence": FIREHOSE_CALLER,
        "kms": ["kms:GenerateDataKey", "kms:Decrypt"], "operations": ["PutRecord", "PutRecordBatch"]}]
    assert built["firehose"]["context"] == {"opaque": OPAQUE}


@pytest.mark.parametrize("page, said, changed", [
    (KINESIS, PRODUCER, PRODUCER.replace("must have", "should have")),
    (KINESIS, CONSUMER, ""),
    (KINESIS, CONSUMER, CONSUMER + " " + CONSUMER),
    (KINESIS, PRODUCER, PRODUCER.replace("`kms:GenerateDataKey`", "`kms:Encrypt`")),
    (KINESIS, '"kinesis:PutRecords"', '"kinesis:PutRecords", "kms:Encrypt"'),
    (KINESIS, CONSUMER_POLICY, CONSUMER_POLICY.replace('"Allow"', '"Deny"', 1)),
    (KINESIS, CONTEXT, CONTEXT + " " + CONTEXT),
    (KINESIS, '"aws:kinesis:arn"', '"kinesis-arn"'),
    (FIREHOSE, FIREHOSE_CALLER, FIREHOSE_CALLER.replace("validates", "checks")),
])
def test_a_page_in_another_form_fails_rather_than_dropping_a_check(page, said, changed):
    assert said in page
    url = next(url for url, each in PAGES.items() if each is page)
    with pytest.raises(ValueError):
        f.build({**PAGES, url: page.replace(said, changed)}.__getitem__)


def test_the_file_is_stale_when_a_page_says_something_else_its_date_aside():
    vendored = json.loads(json.dumps(f.build(PAGES.__getitem__)))
    vendored["_source"]["retrieved"] = "2000-01-01"
    assert not f.stale(vendored, PAGES)
    assert f.stale(vendored, {**PAGES, f.PAGES["firehose"]: FIREHOSE.replace("PutRecord or ", "")})


def test_a_page_that_cannot_be_read_is_not_the_files_fault(capsys):
    def unreachable(url):
        raise OSError("timed out")

    assert f.main(["--verify"], fetch=unreachable) == 2
    assert "could not read" in capsys.readouterr().err

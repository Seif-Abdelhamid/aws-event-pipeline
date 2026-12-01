import json
import sys
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "lambda"))
import handler as h

BUCKET = "evtpipe-test-uploads"


class FakeS3:
    def __init__(self, missing=()):
        self.calls = []
        self.missing = set(missing)

    def head_object(self, Bucket, Key, **kw):
        self.calls.append((Bucket, Key, kw.get("VersionId")))
        if Key in self.missing:
            raise RuntimeError("NoSuchKey")
        return {"ContentType": "text/csv"}


class ConditionalCheckFailed(Exception):
    def __init__(self):
        super().__init__("conditional check failed")
        self.response = {"Error": {"Code": "ConditionalCheckFailedException"}}


class FakeTable:
    def __init__(self):
        self.items = {}

    def put_item(self, Item, ConditionExpression):
        k = (Item["object_key"], Item["version_id"])
        if k in self.items:
            raise ConditionalCheckFailed()
        self.items[k] = Item


def s3_event(key, bucket=BUCKET, version="v1", name="ObjectCreated:Put"):
    return json.dumps(
        {
            "Records": [
                {
                    "eventName": name,
                    "eventTime": "2026-12-01T12:00:00Z",
                    "s3": {"bucket": {"name": bucket}, "object": {"key": key, "size": 42, "eTag": "abc", "versionId": version}},
                }
            ]
        }
    )


def sqs(*bodies):
    return {"Records": [{"messageId": f"m{i}", "body": b} for i, b in enumerate(bodies)]}


@pytest.fixture(autouse=True)
def env(monkeypatch):
    monkeypatch.setenv("BUCKET", BUCKET)


def test_indexes_object_with_decoded_key_and_content_type():
    s3, table = FakeS3(), FakeTable()
    out = h.handler(sqs(s3_event("uploads/q4+report%281%29.csv")), s3=s3, table=table)
    assert out == {"batchItemFailures": []}
    item = table.items[("uploads/q4 report(1).csv", "v1")]
    assert item["content_type"] == "text/csv" and item["size"] == 42
    assert s3.calls == [(BUCKET, "uploads/q4 report(1).csv", "v1")]


def test_redelivery_is_idempotent():
    s3, table = FakeS3(), FakeTable()
    body = s3_event("uploads/a.csv")
    h.handler(sqs(body), s3=s3, table=table)
    out = h.handler(sqs(body), s3=s3, table=table)
    assert out == {"batchItemFailures": []} and len(table.items) == 1


def test_foreign_bucket_is_rejected_not_retried():
    s3, table = FakeS3(), FakeTable()
    out = h.handler(sqs(s3_event("uploads/a.csv", bucket="attacker-bucket")), s3=s3, table=table)
    assert out == {"batchItemFailures": []} and not table.items and not s3.calls


@pytest.mark.parametrize("key", ["private/secret.csv", "uploads%2F..%2Fprivate/x", "uploads/" + "a" * 1100, "uploads/a%00b"])
def test_keys_outside_prefix_or_malformed_are_rejected(key):
    s3, table = FakeS3(), FakeTable()
    h.handler(sqs(s3_event(key)), s3=s3, table=table)
    assert not table.items and not s3.calls


def test_only_object_created_events_are_accepted():
    s3, table = FakeS3(), FakeTable()
    h.handler(sqs(s3_event("uploads/a.csv", name="ObjectRemoved:Delete")), s3=s3, table=table)
    assert not table.items


def test_s3_test_event_is_ignored():
    s3, table = FakeS3(), FakeTable()
    out = h.handler(sqs(json.dumps({"Service": "Amazon S3", "Event": "s3:TestEvent", "Bucket": BUCKET})), s3=s3, table=table)
    assert out == {"batchItemFailures": []} and not table.items


def test_transient_failure_reports_only_that_message():
    s3, table = FakeS3(missing={"uploads/gone.csv"}), FakeTable()
    out = h.handler(sqs(s3_event("uploads/ok.csv"), s3_event("uploads/gone.csv")), s3=s3, table=table)
    assert out == {"batchItemFailures": [{"itemIdentifier": "m1"}]}
    assert ("uploads/ok.csv", "v1") in table.items


def test_unversioned_object_omits_version_id():
    s3, table = FakeS3(), FakeTable()
    h.handler(sqs(s3_event("uploads/a.csv", version=None)), s3=s3, table=table)
    assert s3.calls == [(BUCKET, "uploads/a.csv", None)] and ("uploads/a.csv", "null") in table.items

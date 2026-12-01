"""Index objects uploaded to S3: SQS batch of S3 events -> one DynamoDB item per object version.

Defensive by design:
  * only events for the configured bucket and the uploads/ prefix are processed;
  * object keys are URL-decoded exactly once (S3 event keys are form-encoded), and keys
    with "." / ".." segments are refused so they can't be normalized out of uploads/;
  * writes are idempotent (one item per object_key + version_id; re-deliveries don't duplicate);
  * failures are reported per message (ReportBatchItemFailures), so one bad message
    is retried and eventually dead-lettered without blocking the rest of the batch.
"""

from __future__ import annotations

import json
import logging
import os
import urllib.parse
from typing import Any

log = logging.getLogger()
log.setLevel(logging.INFO)

PREFIX = "uploads/"
MAX_KEY_LEN = 1024


class Rejected(ValueError):
    """An event that must not be indexed (wrong bucket, prefix, or malformed)."""


def _clients():  # pragma: no cover - real AWS clients, replaced in tests
    import boto3

    return boto3.client("s3"), boto3.resource("dynamodb").Table(os.environ["TABLE_NAME"])


def parse_s3_records(body: str, bucket: str) -> list[dict[str, Any]]:
    """Turn one SQS message body (an S3 event notification) into validated object records."""
    event = json.loads(body)
    if event.get("Event") == "s3:TestEvent":  # sent once when the notification is configured
        return []
    out = []
    for rec in event.get("Records", []):
        if not str(rec.get("eventName", "")).startswith("ObjectCreated:"):
            raise Rejected(f"unexpected event {rec.get('eventName')!r}")
        s3 = rec["s3"]
        if s3["bucket"]["name"] != bucket:
            raise Rejected(f"event for foreign bucket {s3['bucket']['name']!r}")
        key = urllib.parse.unquote_plus(s3["object"]["key"])
        if not key.startswith(PREFIX) or len(key) > MAX_KEY_LEN or "\x00" in key:
            raise Rejected(f"key outside {PREFIX} or malformed")
        # S3 stores keys literally, but some HTTP clients/SDKs collapse dot segments, so
        # "uploads/../private/x" could be read as "private/x": refuse "." and ".." segments.
        if any(seg in (".", "..") for seg in key.split("/")):
            raise Rejected("dot segment in key")
        out.append(
            {
                "object_key": key,
                "version_id": s3["object"].get("versionId") or "null",
                "size": int(s3["object"].get("size", 0)),
                "etag": s3["object"].get("eTag", ""),
                "event_time": rec.get("eventTime", ""),
            }
        )
    return out


def index_record(rec: dict[str, Any], bucket: str, s3, table) -> bool:
    """Head the object for its content type and write the item once. Returns False if it already existed."""
    head = s3.head_object(Bucket=bucket, Key=rec["object_key"], **({"VersionId": rec["version_id"]} if rec["version_id"] != "null" else {}))
    item = {**rec, "content_type": head.get("ContentType", "unknown")}
    try:
        table.put_item(Item=item, ConditionExpression="attribute_not_exists(object_key) AND attribute_not_exists(version_id)")
    except Exception as exc:  # botocore ClientError; checked by code to avoid importing botocore here
        if getattr(exc, "response", {}).get("Error", {}).get("Code") == "ConditionalCheckFailedException":
            return False
        raise
    return True


def handler(event: dict[str, Any], context: Any = None, s3=None, table=None) -> dict[str, list[dict[str, str]]]:
    """Lambda entry point for an SQS event source mapping."""
    bucket = os.environ["BUCKET"]
    if s3 is None or table is None:
        s3, table = _clients()
    failures = []
    for msg in event.get("Records", []):
        mid = msg.get("messageId", "?")
        try:
            for rec in parse_s3_records(msg["body"], bucket):
                created = index_record(rec, bucket, s3, table)
                log.info(json.dumps({"key": rec["object_key"], "version": rec["version_id"], "new": created}))
        except Rejected as exc:
            # Not retryable: log and drop (a retry would fail the same way).
            log.warning(json.dumps({"message_id": mid, "rejected": str(exc)}))
        except Exception:
            log.exception("indexing failed for message %s", mid)
            failures.append({"itemIdentifier": mid})
    return {"batchItemFailures": failures}

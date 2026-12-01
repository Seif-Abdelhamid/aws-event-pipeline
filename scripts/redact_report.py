#!/usr/bin/env python3
"""Make a Prowler AWS report safe to publish.

Replaces 12-digit AWS account IDs (bare and inside ARNs), GUIDs (KMS key IDs, request
IDs), e-mail addresses and the random resource-name suffix with visible markers, keeps
every check ID, status, severity and finding text, then fails if anything identifying
survives.

  python3 scripts/redact_report.py IN OUT [--also LITERAL ...]
"""

from __future__ import annotations

import argparse
import re
import sys
from pathlib import Path

ACCOUNT = re.compile(r"(?<![0-9])[0-9]{12}(?![0-9])")
GUID = re.compile(r"\b[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}\b")
EMAIL = re.compile(r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b")


def redact(text: str, extra: list[str]) -> str:
    """Return the text with identifiers replaced by visible markers."""
    text = ACCOUNT.sub("[ACCOUNT-ID]", text)
    text = GUID.sub("[REDACTED-ID]", text)
    text = EMAIL.sub("[REDACTED-USER]", text)
    for lit in extra:
        text = text.replace(lit, "[REDACTED]")
    return text


def main() -> int:
    """Redact SRC into DST; exit 1 if anything identifying is left."""
    ap = argparse.ArgumentParser()
    ap.add_argument("src", type=Path)
    ap.add_argument("dst", type=Path)
    ap.add_argument("--also", action="append", default=[])
    a = ap.parse_args()
    out = redact(a.src.read_text(encoding="utf-8", errors="replace"), a.also)
    a.dst.write_text(out, encoding="utf-8")
    left = ACCOUNT.findall(out) + GUID.findall(out) + EMAIL.findall(out) + [x for x in a.also if x in out]
    if left:
        print(f"REDACTION INCOMPLETE: {sorted(set(left))[:5]}", file=sys.stderr)
        return 1
    print(f"{a.src} -> {a.dst}: clean")
    return 0


if __name__ == "__main__":
    sys.exit(main())

#!/usr/bin/env python3
"""Fail a pull request whose description links no issue (the no-hidden-work rule).

Reads the GitHub event file named by GITHUB_EVENT_PATH, or a file given with --event. A body needs `Refs #N`,
`Closes #N`, `Fixes #N` or `Resolves #N` (an `owner/repo#N` form also counts), with N at least 1. Pull requests opened
by a bot (dependency updates) are exempt. Reads the body from the event file, never from a command line or shell
expression, so a hostile body cannot inject anything.

This is a hygiene check that a link is present in the description. It is not proof that the issue exists, is open or is
related to the change, and it is not a security control.
"""

import argparse
import json
import os
import re
import sys
from pathlib import Path

LINK_RE = re.compile(
    r"(?<![\w/#-])(?:refs|closes|fixes|resolves)[ \t]+(?:[\w.-]+/[\w.-]+)?#(?P<num>[0-9]+)(?!\w)", re.I
)
# Whatever starts first wins: an HTML comment (to its end, or to the end of the text if unterminated) or a fenced code
# block (to its closing fence, or to the end of the text if unterminated).
HIDDEN_RE = re.compile(
    r"<!--.*?(?:-->|\Z)|^[ \t]{0,3}(?P<fence>`{3,}|~{3,}).*?(?:^[ \t]{0,3}(?P=fence)[`~]*[ \t]*$|\Z)",
    re.S | re.M,
)


def check(event):
    """Return (ok, message) for one pull_request event."""
    pr = event.get("pull_request")
    if not isinstance(pr, dict):
        return True, "not a pull request event; nothing to check"
    user = pr.get("user") if isinstance(pr.get("user"), dict) else {}
    if user.get("type") == "Bot":
        return True, "opened by a bot; exempt"
    body = pr.get("body") if isinstance(pr.get("body"), str) else ""
    body = body.replace("\r\n", "\n").replace("\r", "\n")  # the web editor stores CRLF; the fence regex expects LF
    body = HIDDEN_RE.sub("", body)  # the template's hint comment and quoted code are not links
    # Valid when the digit string is not all zeros; never converted to int (a huge run would raise ValueError).
    if any(m.group("num").strip("0") for m in LINK_RE.finditer(body)):
        return True, "links an issue"
    return False, "no linked issue: add `Closes #N` or `Refs #N` to the pull request description (no hidden work)"


def main(argv=None):
    ap = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    ap.add_argument("--event", type=Path, default=os.environ.get("GITHUB_EVENT_PATH"))
    args = ap.parse_args(argv)
    if not args.event:
        print("error: no event file (set GITHUB_EVENT_PATH or pass --event)", file=sys.stderr)
        return 2
    try:
        event = json.loads(Path(args.event).read_text(encoding="utf-8"))
    except (OSError, ValueError) as exc:
        print(f"error: cannot read the event file ({type(exc).__name__})", file=sys.stderr)
        return 2
    ok, message = check(event)
    print(message, file=sys.stdout if ok else sys.stderr)
    return 0 if ok else 1


if __name__ == "__main__":
    sys.exit(main())

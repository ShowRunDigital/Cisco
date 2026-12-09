#!/usr/bin/env python3
"""GOBLIN guard: a Claude Code PreToolUse hook that checks dispatches and the Warchief's waits.

Warn mode (the default) allows everything and tells the session what it got wrong. Block mode denies the call.
It is a speed bump and an audit trail, not a security boundary: a brief is model-written text, so any line in it can
be typed by a model that a prompt injection has talked into it.

Rules (names appear in messages and in the log):
  no-model, inherit-model, unapproved-model   a dispatch must name an exact standard or cheap model (models.json)
  no-issue, issue-placeholder                 a dispatch brief needs a line `issue: owner/repo#N` with N >= 1
  lead-wait                                   the lead must not block on `gh run watch`, `sleep`, polling loops

The issue check is format only: it does not ask GitHub whether the issue exists. Fails open: if the event cannot be
read, the call is allowed with a visible warning. Standard library only, Python 3.11+, runs on macOS, Linux, Windows.

    goblin_guard.py [--mode warn|block]      read one hook event on stdin, print the verdict JSON (or nothing)
    goblin_guard.py --summary [--project D]  print counts from the decision log
"""

import argparse
import json
import os
import re
import sys
from collections import Counter
from datetime import UTC, datetime
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
DISPATCH_TOOLS = {"Agent", "Task"}
SHELL_TOOLS = {"Bash"}
ALIASES = {"sonnet", "haiku"}  # the standard and cheap tiers; opus and fable are the gated tier
LOG_NAME = ".goblin-state/guard-log.jsonl"
MIN_REASON_CHARS = 12
SLEEP_THRESHOLD_SECONDS = 10

ISSUE_RE = re.compile(r"^[ \t]*issue:[ \t]*(?P<repo>[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+)#(?P<num>\d+)[ \t]*$", re.M | re.I)
ISSUE_LINE_RE = re.compile(r"^[ \t]*issue:", re.M | re.I)
MODEL_LINE_RE = re.compile(r"^[ \t]*model:[ \t]*(?P<model>\S+)[ \t]*$", re.M | re.I)
AGENT_MODEL_RE = re.compile(r"^model:[ \t]*(?P<model>\S+)[ \t]*$", re.M)

# A command word counts only at command position: the start, after ; & | ( { ` or a newline, after do/then/else.
POS = r"(?:^|[;&|(){`\n]|\$\(|\b(?:do|then|else)\b)[ \t]*(?:\w+=\S*[ \t]+)*"
GH_RUN_WATCH_RE = re.compile(POS + r"gh[ \t]+run[ \t]+watch\b", re.M)
GH_CHECKS_WATCH_RE = re.compile(POS + r"gh[ \t]+pr[ \t]+checks\b[^\n;&|]*?(?:--watch\b|[ \t]-w\b)", re.M)
SLEEP_RE = re.compile(
    POS + r"(?:sleep[ \t]+(?P<arg>[^\s;&|)]+)|Start-Sleep[ \t]+(?:-Seconds[ \t]+)?(?P<ps>[^\s;&|)]+))", re.M
)
LOOP_RE = re.compile(POS + r"(?:while|until|for)\b", re.M)
EXEMPT_RE = re.compile(r"#[ \t]*lead-wait:[ \t]*ok[ \t]*-[ \t]*(?P<reason>.+)$", re.M)


def allowed_models(root=ROOT):
    """Exact model ids from models.json plus the cheap and standard aliases. Never inherit."""
    ids = set(ALIASES)
    try:
        tiers = json.loads((Path(root) / "models.json").read_text(encoding="utf-8"))["tiers"]
        for tier in tiers.values():
            ids.update(v for v in tier.values() if isinstance(v, str) and not v.startswith("TODO"))
    except (OSError, ValueError, KeyError, AttributeError):
        pass  # no models.json: only the aliases count; the finding below says what is wrong
    return ids


def agent_file_model(project, subagent_type):
    """The model pinned in .claude/agents/<type>.md, or None when there is no such file or no model line."""
    if not isinstance(subagent_type, str) or not re.fullmatch(r"[A-Za-z0-9_-]+", subagent_type):
        return None
    path = Path(project) / ".claude" / "agents" / f"{subagent_type}.md"
    try:
        head = path.read_text(encoding="utf-8").split("---")[1]
    except (OSError, IndexError):
        return None
    m = AGENT_MODEL_RE.search(head)
    return m.group("model") if m else None


def dispatch_findings(tool_input, project, root=ROOT):
    prompt = tool_input.get("prompt") if isinstance(tool_input.get("prompt"), str) else ""
    found = []

    model = tool_input.get("model")
    if not (isinstance(model, str) and model.strip()):
        m = MODEL_LINE_RE.search(prompt)
        model = m.group("model") if m else agent_file_model(project, tool_input.get("subagent_type"))
    model = model.strip().strip("\"'") if isinstance(model, str) else None
    if not model:
        found.append(
            ("no-model", "the dispatch names no model; add a `model:` line, or use a role agent that pins one")
        )
    elif model.lower() == "inherit":
        found.append(("inherit-model", "`inherit` can silently become the expensive model; name an exact model"))
    elif model not in allowed_models(root) and model.lower() not in ALIASES:
        found.append(
            (
                "unapproved-model",
                f"model {model!r} is not in models.json (or is the gated tier); it needs the human's recorded OK",
            )
        )

    issues = list(ISSUE_RE.finditer(prompt))
    if not issues:
        why = "an `issue:` line is not in the form owner/repo#N" if ISSUE_LINE_RE.search(prompt) else "no `issue:` line"
        found.append(("no-issue", f"{why}; every dispatch needs `issue: owner/repo#N` (no hidden work)"))
    elif all(i.group("repo").lower() == "owner/repo" or int(i.group("num")) == 0 for i in issues):
        found.append(("issue-placeholder", "the `issue:` line is still the template placeholder; name the real issue"))
    return found


def _seconds(arg):
    """Seconds a sleep argument means, or None when it cannot be read (an unreadable argument counts as long)."""
    m = re.fullmatch(r"(\d+(?:\.\d+)?)([smhd]?)", arg or "")
    if not m:
        return None
    return float(m.group(1)) * {"": 1, "s": 1, "m": 60, "h": 3600, "d": 86400}[m.group(2)]


def wait_findings(command, background):
    if background or not isinstance(command, str):
        return []
    exempt = EXEMPT_RE.search(command)
    if exempt and len(exempt.group("reason").strip()) >= MIN_REASON_CHARS:
        return []
    found = []
    if GH_RUN_WATCH_RE.search(command) or GH_CHECKS_WATCH_RE.search(command):
        found.append("watches CI in the foreground")
    sleeps = [m.group("arg") or m.group("ps") for m in SLEEP_RE.finditer(command)]
    if sleeps and LOOP_RE.search(command):
        found.append("polls in a loop with sleep")
    elif any((s := _seconds(a)) is None or s >= SLEEP_THRESHOLD_SECONDS for a in sleeps):
        found.append(f"sleeps {SLEEP_THRESHOLD_SECONDS} seconds or more")
    if not found:
        return []
    why = "; ".join(found)
    return [
        (
            "lead-wait",
            f"this command {why}. The lead never waits: rerun it with run_in_background, or hand the wait to a monitor "
            "agent. If a foreground wait is intended, add `# lead-wait: ok - <reason>`",
        )
    ]


def evaluate(event, root=ROOT):
    """The list of (rule, message) findings for one hook event."""
    tool = event.get("tool_name")
    tool_input = event.get("tool_input") if isinstance(event.get("tool_input"), dict) else {}
    project = event.get("cwd") or os.environ.get("CLAUDE_PROJECT_DIR") or "."
    if tool in DISPATCH_TOOLS:
        return dispatch_findings(tool_input, project, root)
    if tool in SHELL_TOOLS:
        if event.get("agent_id") or event.get("agent_type"):  # a subagent may watch; only the lead may not
            return []
        return wait_findings(tool_input.get("command"), tool_input.get("run_in_background") is True)
    return []


def render(findings, mode):
    """The JSON the hook prints, or an empty string for a clean call."""
    if not findings:
        return ""
    reason = "goblin guard: " + "; ".join(f"[{rule}] {msg}" for rule, msg in findings)
    if mode == "block":
        return json.dumps(
            {
                "hookSpecificOutput": {
                    "hookEventName": "PreToolUse",
                    "permissionDecision": "deny",
                    "permissionDecisionReason": reason,
                }
            }
        )
    return json.dumps(
        {
            "systemMessage": f"{reason} (warn mode: allowed)",
            "hookSpecificOutput": {
                "hookEventName": "PreToolUse",
                "additionalContext": f"{reason}. Fix this in the next brief or command.",
            },
        }
    )


def log_decision(project, event, findings, mode):
    """Append one counts-only line: no prompt, command or path text ever goes in the log. Best effort."""
    st = event.get("subagent_type") or (event.get("tool_input") or {}).get("subagent_type")
    st = st if isinstance(st, str) and re.fullmatch(r"[A-Za-z0-9_-]{1,40}", st) else None
    record = {
        "ts": datetime.now(UTC).isoformat(timespec="seconds"),
        "tool": event.get("tool_name") if event.get("tool_name") in DISPATCH_TOOLS | SHELL_TOOLS else "other",
        "role": st,
        "mode": mode,
        "rules": [r for r, _ in findings],
        "decision": "allow" if not findings else ("deny" if mode == "block" else "warn"),
    }
    try:
        path = Path(project) / LOG_NAME
        path.parent.mkdir(parents=True, exist_ok=True)
        with path.open("a", encoding="utf-8", newline="\n") as fh:
            fh.write(json.dumps(record) + "\n")
    except OSError:
        pass


def summary(project):
    path = Path(project) / LOG_NAME
    if not path.is_file():
        return "no decisions logged yet"
    decisions, rules, total = Counter(), Counter(), 0
    for line in path.read_text(encoding="utf-8").splitlines():
        try:
            rec = json.loads(line)
        except ValueError:
            continue
        total += 1
        decisions[rec.get("decision")] += 1
        rules.update(rec.get("rules", []))
    out = [f"{total} checked calls: " + ", ".join(f"{k}={v}" for k, v in sorted(decisions.items()))]
    out += [f"  {rule}: {n}" for rule, n in rules.most_common()]
    return "\n".join(out)


def main(argv=None, stdin=None, stdout=None):
    stdin, stdout = stdin or sys.stdin, stdout or sys.stdout
    ap = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    ap.add_argument("--mode", choices=("warn", "block"), default=os.environ.get("GOBLIN_GUARD_MODE", "warn"))
    ap.add_argument("--summary", action="store_true", help="print counts from the decision log and exit")
    ap.add_argument("--project", default=os.environ.get("CLAUDE_PROJECT_DIR", "."))
    try:
        args, _ = ap.parse_known_args(argv)  # unknown words are ignored: the hook must never fail on its command line
    except SystemExit:
        args = argparse.Namespace(mode="warn", summary=False, project=".")
    if args.summary:
        print(summary(args.project), file=stdout)
        return 0
    try:
        event = json.loads(stdin.read())
        if not isinstance(event, dict):
            raise ValueError("event is not an object")
        findings = evaluate(event)
    except Exception as exc:  # a hook must fail open and say so
        msg = f"goblin guard: could not check this call ({type(exc).__name__}); allowed without a check"
        print(json.dumps({"systemMessage": msg}), file=stdout)
        return 0
    if findings or event.get("tool_name") in DISPATCH_TOOLS:
        log_decision(event.get("cwd") or args.project, event, findings, args.mode)
    out = render(findings, args.mode)
    if out:
        print(out, file=stdout)
    return 0


if __name__ == "__main__":
    sys.exit(main())

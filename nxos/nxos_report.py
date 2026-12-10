"""Offline report for ShowRunDigital's nxos_preflight.py. Python 3.8+ only."""
import argparse
import csv
import html
import re
from collections import Counter
from pathlib import Path

HEADER = re.compile(r"(?m)^={8,}[ \t]*\n\[(\d+)/(\d+)\]\s+(show [^\n]+)\n={8,}[ \t]*$")
FAILED = re.compile(r"(?im)^\s*(?:\[COMMAND FAILED:|% ?(?:invalid|incomplete|ambiguous|error)|invalid command|\[COLLECTOR STATUS:\s*COMMAND_ERROR)")
INSTALL_FAIL = re.compile(r"(?i)pre[- ]upgrade check failed|unable to verify nxos image|no such file or directory|install(?:ation)? (?:has )?failed|compatibility check (?:has )?failed|(?:not|in)compatible with (?:the )?(?:target|image)")
HASH = re.compile(r"(?i)\b[a-f0-9]{128}\b")
LEVEL = {"BLOCKER": 0, "REVIEW": 1, "UNKNOWN": 2, "INFO": 3}
FOCUS = {
    "vPC": r"show vpc brief",
    "Port channels": r"show port-channel summary",
    "FEX": r"show fex(?: detail)?",
    "Optics / DACs": r"show interface(?: ethernet \S+)? transceiver(?: .*)?",
    "Checksum": r"show file .* sha512sum",
    "Installer": r"show install all impact(?: nxos .*)?",
}


def read_text(path):
    data = path.read_bytes()
    return data.decode("utf-16" if data.startswith((b"\xff\xfe", b"\xfe\xff")) else "utf-8-sig",
                       errors="replace").replace("\r\n", "\n").replace("\r", "\n")


def inspect(path, text, row, expected):
    name = row.get("device") or path.stem
    hits = []
    result = dict(device=name, model="Unknown", version=row.get("version") or "Unknown",
                  connection=row.get("connection") or "Unknown", log=path.name)
    result.update({k: "Not run" for k in FOCUS})
    add = lambda level, check, detail, action: hits.append((level, name, check, detail, action))
    if row.get("connection", "").upper() == "FAILED" or re.search(r"(?m)^CONNECTION FAILED", text):
        result["connection"] = "Failed"
        add("BLOCKER", "Collection", "SSH failed.", "Restore collection and rerun the missing checks.")
    elif HEADER.search(text) and result["connection"] == "Unknown":
        result["connection"] = "Output captured"
    if not text:
        add("UNKNOWN", "Collection", "Device log missing or unreadable.", "Locate the TXT log and rerun.")
        for field in FOCUS:
            result[field] = "Unknown"
        return result, hits
    for p, k in ((r"Cisco Nexus\S*\s+(\S+)\s+Chassis", "model"),
                 (r"(?m)^\s*NXOS:\s*version\s+(\S+)", "version")):
        m = re.search(p, text, re.I)
        if m:
            result[k] = m.group(1)
    blocks = list(HEADER.finditer(text))
    if not blocks:
        add("UNKNOWN", "Collection", "No collector command sections recognized.", "Use the original per-switch TXT files.")
        for field in FOCUS:
            result[field] = "Unknown"
        return result, hits
    if len({int(m[1]) for m in blocks}) < max(int(m[2]) for m in blocks):
        add("REVIEW", "Collection", "Some command sections are missing.", "Check for a partial or interrupted log.")
    if row.get("error") and result["connection"] != "Failed":
        add("REVIEW", "Collection", "The summary CSV reports a collection error.", "Inspect the CSV error and the raw device log.")
    for i, m in enumerate(blocks):
        cmd = " ".join(m[3].lower().split())
        raw = text[m.end():blocks[i+1].start() if i+1 < len(blocks) else len(text)]
        body = re.split(r"(?im)^\s*\[(?:COLLECTOR STATUS:|COMMAND FAILED:)", raw, maxsplit=1)[0].strip()
        field = next((k for k, p in FOCUS.items() if re.fullmatch(p, cmd)), None)
        if FAILED.search(raw):
            if field:
                result[field] = "Command failed"
            add("BLOCKER" if field in {"Checksum", "Installer"} else "REVIEW", field or "Collection",
                m[3] + (" timed out." if "ReadTimeout" in raw else " returned a command error."),
                "Retry from a fresh session; keep long counters separate from hash and impact checks.")
            continue
        # The collector's own review verdicts must reach the report for every command.
        statuses = re.findall(r"(?m)^\[COLLECTOR STATUS: (\w+)\]", raw)
        status = statuses[-1] if statuses else ""
        if status == "REVIEW_MESSAGE":
            message = next((s.strip() for s in body.splitlines() if s.lstrip().startswith("%")), "")
            add("REVIEW", field or "Collection", f"{m[3]} returned a CLI message: {message}",
                "Read the raw log and confirm the command did what was intended.")
        if field is None:
            if status == "REVIEW_EMPTY":
                add("REVIEW", "Collection", f"{m[3]} returned no output.",
                    "Confirm that no output is expected, or repeat the command.")
            continue
        if not body:
            result[field] = "No output"
            add("UNKNOWN", field, "The command section is empty.", "Repeat the command.")
            continue
        if field == "Installer":
            if INSTALL_FAIL.search(body):
                result[field] = "Failed"
                reason = next((s.strip() for s in body.splitlines() if INSTALL_FAIL.search(s)), "Installer failure.")
                add("BLOCKER", field, reason, "Verify the staged image path, compare SHA-512, and rerun impact.")
            else:
                disruptive = re.search(r"(?im)^\s*(?:\d+\s+\S+\s+(?:yes\s+)?disruptive\b|.*\b(?:upgrade|install(?:ation)?)\s+(?:will be|is)\s+disruptive\b)", body)
                result[field] = "Disruption reported" if disruptive else "Manual review"
                add("REVIEW", field, "Installer reports disruption." if disruptive else "Installer output captured, not an approval.",
                    "Read the full impact table, confirm any reload and firmware steps, and plan the outage.")
        elif field == "Checksum":
            values = set(v.lower() for v in HASH.findall(body))
            if len(values) != 1:
                result[field] = "Couldn't parse"
                add("UNKNOWN", field, "No unique SHA-512 found.", "Verify the image path and rerun SHA-512.")
            elif not expected:
                result[field] = "Captured, not compared"
                add("REVIEW", field, "A SHA-512 was captured but not compared.", "Use Cisco's hash for this exact image with --sha512.")
            elif expected in values:
                result[field] = "Matches supplied hash"
            else:
                result[field] = "Mismatch"
                add("BLOCKER", field, "SHA-512 does not match the supplied value.", "Confirm the intended image and replace or re-copy if needed.")
        elif field == "vPC":
            labels = {"Peer status": "peer adjacency formed ok", "vPC keep-alive status": "peer is alive",
                      "Configuration consistency status": "success", "Per-vlan consistency status": "success",
                      "Type-2 consistency status": "success"}
            found = {}
            for label, good in labels.items():
                value = re.search(r"(?im)^\s*" + re.escape(label) + r"\s*:\s*(.+)$", body)
                if value:
                    found[label] = value[1].strip().lower() == good
            bad = [label for label, ok in found.items() if not ok]
            if bad:
                result[field] = "Review"
                add("REVIEW", field, "Unexpected state: " + ", ".join(bad) + ".", "Inspect vPC health before touching either peer.")
            elif len(found) == len(labels):
                result[field] = "Peer / consistency OK"
            else:
                result[field] = "Couldn't parse"
                add("UNKNOWN", field, "Not all peer/consistency fields were recognized.", "Check show vpc brief and the peer-link table manually.")
        elif field == "Port channels":
            channels = list(re.finditer(r"(?im)^\s*\d+\s+(Po\d+)\(([A-Z]+)\)\s+([^\n]+)", body))
            if not channels:
                result[field] = "Couldn't parse"
                add("UNKNOWN", field, "No port-channel rows recognized.", "Check whether the device has configured bundles.")
                continue
            result[field] = f"{sum('U' in c[2].upper() for c in channels)}/{len(channels)} up"
            for j, channel in enumerate(channels):
                segment = body[channel.start():channels[j+1].start() if j+1 < len(channels) else len(body)]
                members = re.findall(r"(?i)\b(?:Eth|Ethernet)\d+(?:/\d+)+(?:\.\d+)?\(([a-z]+)\)", segment)
                count = sum(x == "P" for x in members)
                if "U" not in channel[2].upper() or count < len(members):
                    add("REVIEW", field, f"{channel[1]} ({channel[2]}): {count}/{len(members)} listed members bundled.",
                        "Confirm whether this is expected; compare member state after the upgrade.")
        elif field == "FEX":
            lines = [t for t in body.splitlines() if re.match(r"^\s*\d+\s+", t)
                     and re.search(r"\b(?:N2K|N9K)-", t, re.I)]
            if not lines:
                result[field] = "Couldn't parse"
                add("UNKNOWN", field, "No FEX inventory rows recognized.", "Confirm whether FEXs are attached.")
                continue
            online = sum(bool(re.search(r"\bOnline\b", t, re.I)) for t in lines)
            models = sorted({re.search(r"\b(?:N2K|N9K)-[\w-]+", t, re.I)[0] for t in lines})
            result[field] = f"{online}/{len(lines)} online; " + ", ".join(models)
            add("REVIEW" if online != len(lines) else "INFO", field,
                result[field], "Confirm parent and cabling topology; verify FEX and uplinks recover before upgrading the mate.")
        elif field == "Optics / DACs":
            types = Counter(re.findall(r"(?im)^\s*type\s+is\s+([^\n]+)", body))
            if not types:
                result[field] = "Couldn't parse"
                add("UNKNOWN", field, "No transceiver type lines recognized.", "Check the optical or DAC inventory manually.")
            else:
                result[field] = ", ".join(f"{k.strip()} ({v})" for k, v in types.most_common())
                add("INFO", field, "Inventory captured; compatibility not verified.",
                    "Check exact PIDs against both endpoints; inspect critical links before and after.")
    for field in ("Checksum", "Installer"):
        if result[field] == "Not run":
            add("REVIEW", field, "No matching command in this log.", "Collect this check on the exact staged image.")
    return result, hits


def render(folder, results, hits):
    esc = lambda x: html.escape(str(x), quote=True)
    table = lambda head, rows: ("<table><thead><tr>" + "".join("<th>" + esc(x) + "</th>" for x in head)
        + "</tr></thead><tbody>" + "".join("<tr>" + "".join("<td>" + esc(x) + "</td>" for x in r)
        + "</tr>" for r in rows) + "</tbody></table>")
    cols = ["device", "model", "version", "connection", *FOCUS, "log"]
    counts = Counter(h[0] for h in hits)
    summary = (f"{len(results)} device(s). {counts['BLOCKER']} blocker(s), "
               f"{counts['REVIEW']} review finding(s), {counts['UNKNOWN']} unknown(s).")
    if counts["BLOCKER"]:
        story = "The run has blockers. Resolve them and verify fresh output before scheduling the affected switch."
    elif counts["REVIEW"] or counts["UNKNOWN"]:
        story = "The logs provide a baseline, but some checks still need review or evidence."
    else:
        story = "No blockers or review findings were parsed. This is a baseline, not upgrade approval."
    order = sorted(hits, key=lambda h: (LEVEL[h[0]], h[1].lower(), h[2]))
    return """<!doctype html><html lang="en"><meta charset="utf-8"><title>Nexus preflight report</title>
<style>body{font:16px system-ui,sans-serif;color:#182534;background:#f4f7fa;margin:2rem auto;padding:0 1rem;max-width:1200px}
h1,h2{line-height:1.2} p{max-width:84ch}.summary{background:#e3effa;border-left:5px solid #245882;padding:1rem}
.scroll{overflow:auto}table{border-collapse:collapse;background:white;width:100%;font-size:.9rem}
th,td{text-align:left;vertical-align:top;padding:.55rem .65rem;border-bottom:1px solid #dbe2eb}th{background:#e4eaf2}
tr:nth-child(even){background:#f8fafc} @media print{body{background:white;margin:0}tr{break-inside:avoid}}</style><body>
<h1>Nexus preflight report</h1>""" + (
        f"<p>Run: {esc(folder.name)}</p><div class='summary'><strong>{esc(summary)}</strong><br>{esc(story)}</div>"
        + "<h2>Findings and next actions</h2><div class='scroll'>"
        + (table(("Priority", "Device", "Check", "What the log says", "Next action"), order) if order else "<p>No findings parsed.</p>")
        + "</div><h2>Switch baseline</h2><div class='scroll'>"
        + table(cols, ([r.get(c, "") for c in cols] for r in results))
        + "</div><p>One-run snapshot. Missing checks are not passes. An up port-channel can have down members. "
          "This report does not infer FEX redundancy, validate optics compatibility, or approve a change.</p></body></html>")


def main():
    p = argparse.ArgumentParser(description="Summarize one local NX-OS collector run as HTML.")
    p.add_argument("run_folder", type=Path)
    p.add_argument("--sha512", type=str.lower, help="Cisco-published SHA-512 for the single image checked in this run")
    p.add_argument("--output", type=Path, help="New HTML file; default: nexus_report.html inside the run folder")
    a = p.parse_args()
    if a.sha512 and not HASH.fullmatch(a.sha512):
        p.error("--sha512 must have exactly 128 hexadecimal characters")
    if not a.run_folder.is_dir():
        p.error(f"Not a folder: {a.run_folder}")
    summary = a.run_folder / "summary.csv"
    files = sorted(a.run_folder.glob("*.txt"))
    if not files:
        p.error("No .txt device logs in that folder")
    rows = {}
    try:
        if summary.is_file():
            with summary.open(encoding="utf-8-sig", newline="") as stream:
                for r in csv.DictReader(stream):
                    if r.get("device"):
                        rows[r["device"].casefold()] = r
        results, hits, seen = [], [], set()
        for f in files:
            t = read_text(f)
            label = re.search(r"(?m)^DEVICE:\s*([^\n]+)", t)
            name = label[1].strip() if label else f.stem
            key = name.casefold()
            if key in seen:
                hits.append(("REVIEW", name, "Collection", "Duplicate device label in TXT logs.", "Check for overlapping exports."))
            seen.add(key)
            r, findings = inspect(f, t, rows.get(key, {"device": name}), a.sha512)
            results.append(r)
            hits.extend(findings)
        for key, row in rows.items():
            if key not in seen:
                r, findings = inspect(Path("(missing)"), "", row, a.sha512)
                results.append(r)
                hits.extend(findings)
        output = a.output or a.run_folder / "nexus_report.html"
        with output.open("x", encoding="utf-8") as stream:
            stream.write(render(a.run_folder, results, hits))
    except (OSError, UnicodeError) as e:
        p.error(str(e) + " (use --output to choose a new file if the report already exists)")
    print(f"Report: {output.resolve()}")


if __name__ == "__main__":
    main()


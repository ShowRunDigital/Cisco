# Wireless client check: why is this one client slow or dropping?

`wireless_client_check.py` looks at ONE wireless client on a Catalyst 9800 (IOS XE 17.12) and lists the likely causes of slow speed or drops and roaming. It reads from the controller over SSH with Netmiko. It sends `show` commands only.

> **Status: the parsers have not been tested against a real 17.12 controller.** Cisco publishes no sample of the 17.12 client detail output, and the script was built from Cisco's field names and the command reference. The tests use made-up output. If a metric shows as UNKNOWN on your controller, use `--capture` (section 6) and share the redacted files so the parser can be fixed.

## 1. What it does and does not do

Does:

- Finds the client by MAC, or by IP through the controller's device-tracking table.
- Takes one snapshot, or several (`--repeat`), and judges signal, SNR, rate, retries, drops, channel load, noise, interference, client state, and the wireless log history (associations and delete events).
- Names a likely cause above the findings (section 4), with the evidence and one next step.
- Writes a summary, a CSV and the raw event text, with usernames masked.
- Re-checks a saved capture offline (`--from-capture`, section 6), with no connection.

Does not:

- Change anything on the controller. It sends only `show` commands, with no pipe, no `redirect`, no `debug`, no `internal`, no `clear` and no configuration mode. Every command is checked in code before it is sent, and every MAC, IP, AP name and hour value is validated before it goes into a command.
- Find a client by username. Cisco documents no command for that. Use the MAC or the IP.
- Judge mobility history or mobility statistics. There is no sample of that output, so the raw text is shown (masked) and not interpreted.
- Work on a client that is not connected. Live metrics need the device to be associated at the time.

Note: Netmiko itself sends `terminal length 0` and `terminal width 511` when it connects. These are session display settings and change no configuration. The script cannot prevent them.

## 2. Install and run

Python 3.10 or later and Netmiko 4.x.

```
cd /path/to/repo
python3 -m venv .venv
. .venv/bin/activate
pip install "netmiko>=4,<5"
```

Examples (use placeholders like these; the script prompts for the SSH password):

```
python troubleshooting/wireless_client_check.py --host 192.0.2.10 --username user --mac aaaa.bbbb.cccc
python troubleshooting/wireless_client_check.py --host host.example --ip 192.0.2.50 --log-hours 4
python troubleshooting/wireless_client_check.py --host host.example --mac aa:aa:bb:bb:cc:cc --repeat 10 --interval 30
python troubleshooting/wireless_client_check.py --host host.example --mac aaaa.bbbb.cccc --capture
python troubleshooting/wireless_client_check.py --from-capture ts_reports/20261224_101500_000000
```

If you give neither `--mac` nor `--ip`, it asks for one. `--help` works without Netmiko installed.

## 3. Options

| Option | Meaning |
| --- | --- |
| `--mac MAC` | Client MAC in any common format (dotted, colon, dash or 12 hex digits). Normalised to dotted form. |
| `--ip ADDRESS` | Client IPv4 or IPv6 address. Looked up with `show wireless device-tracking database ip`. Stops if there is no match, or the address maps to more than one MAC. Cannot be used with `--mac`. |
| `--host` | Controller IP or DNS name. Asked for if missing. |
| `--username` | SSH login username. Asked for if missing. The password is always prompted and never stored. |
| `--repeat N` | Number of samples. Default 1. |
| `--interval SECONDS` | Wait between samples. Default 60, minimum 10. |
| `--log-hours N` | Hours of wireless log to read. Default 1. Reading the log can be slow; if it fails, the run continues and the log metrics are UNKNOWN. |
| `--relaxed` | Use the relaxed thresholds (section 5). The default is strict, for a mix of voice, video and data. |
| `--capture` | Also write redacted raw command output to `raw/` (section 6). |
| `--show-usernames` | Show client usernames instead of `<user>` in the on-screen summary and the report files. It never unmasks the capture files. |
| `--accept-crash-risk` | Run the client detail command even on 17.12.x below 17.12.5, or when the version cannot be read (see section 7). |
| `--band {24,5,6}` | Tell the script which band the client is on (GHz), when it cannot be told from the Protocol and Channel text (section 4). If the Protocol text clearly names a different band, the script warns, skips the RF check and gives no all-clear. |
| `--redact TEXT` | Extra word to remove from the capture files. Repeatable. Removed wherever it appears, in any case, in one pass (each word gets its own `REDACTED-n`; one never rewrites another's placeholder). |
| `--from-capture DIR` | Offline re-check of a saved run: its folder or its `raw/` folder (section 6). No connection, no password prompt, no Netmiko. Cannot be combined with `--mac`, `--ip`, `--host`, `--username`, `--repeat`, `--interval`, `--log-hours`, `--accept-crash-risk`, `--capture` or `--redact` (exit 2, nothing written). `--relaxed`, `--band`, `--show-usernames` and `--output` still work. `--output` must not be inside the capture folder. |
| `--output DIR` | Where reports go. Default `ts_reports`. |

Exit codes: `0` everything checked and nothing wrong; `1` the run failed or was stopped (for example the crash gate, an IP that does not resolve, an SSH failure, or Ctrl-C); `2` usage error; `3` findings, or a key metric could not be read.

## 4. Output and how to read it

Each run writes `<output>/<timestamp>/`:

- `findings.txt`: the same summary that is printed on screen.
- `samples.csv`: one row per sample (values from the detail and RF output; text cells that start with `=`, `+`, `-` or `@` are prefixed with `'` so Excel does not run them).
- `events.txt`: the wireless log lines, plus the raw mobility history and mobility statistics text.
- `raw/`: only with `--capture`.

Reading the summary:

- `LIKELY CAUSE`: above the finding list (section 4a).
- `RESULT: N FINDING(S)`: each finding gives the value seen, the threshold with its source tag, and a short next step.
- `RESULT: INCOMPLETE`: a key metric (state, RSSI, SNR, channel utilisation, interference) could not be read in every sample, or (offline) the capture cannot show that the original run took all its samples. There is no all-clear in that case. The `UNKNOWN` list says why for each metric and, with `--repeat`, which samples.
- `RESULT: NO PROBLEMS FOUND in the metrics that were read`: every key metric was read in every sample, the client was on the controller in every sample, and nothing crossed a threshold. Other metrics may still be listed as UNKNOWN. This is the only exit 0.
- `Notes` are not problems: a 2.4 GHz client, decrypt or MIC failures (in repeat mode only when rising), roams between samples, a client that reconnected, and warnings about the controller version.

Counters (retries, drops, decrypt, MIC) on the controller are cumulative since the client associated. With one sample the script judges the cumulative value. With `--repeat` it judges the change between samples; a counter that went down means the client reconnected, and that interval is not judged. Retries and drops are judged only when at least 100 packets were sent in the window.

In repeat mode it also reports AP or BSSID changes (roams), a client that disappears from the controller, and the lowest and highest RSSI and SNR.

One rule for unknowns across samples: a per-sample metric (state, RSSI, SNR, channel utilisation, noise, interference) is UNKNOWN for the whole run if any sample that should have read it did not, for whatever reason (a rejected auto-rf command, an AP name with unusual characters, a band that cannot be told after a roam, a `--band` conflict, a missing RSSI line, or a sample where the client could not be read at all). The UNKNOWN line names those samples and why. Values that were read in other samples still give their findings, so a real problem is never hidden, but they never give an all-clear on their own. A sample where the controller's summary clearly shows the client is not there reads no metrics and is always a finding: `Client not on the controller` (before the client first appears, or in every sample) or `Client disappeared` (after it was seen).

The band comes from the Protocol and Channel text. If it cannot be told with certainty (for example 802.11ax on channel 36 could be 5 or 6 GHz), there are two ways out:

- `--band 5` (or `24`, `6`) sets it by hand. If the Protocol text clearly names another band, the conflict is printed as a warning, the RF check is skipped and the RF metrics are UNKNOWN, so there is no all-clear from the wrong radio. With `--repeat` this follows the rule above: one conflicting sample makes the RF metrics UNKNOWN for the run.
- If the detail output has an `AP slot` value, the script asks `show ap auto-rf` for each band and accepts a band only if its block has a `Slot ID` equal to that slot **and** lists the client's serving channel, and exactly one band matches. Otherwise the band stays `unknown`, the RF check is skipped, and channel utilisation, noise and interference are UNKNOWN. The script does not guess.

The RF block used is always the client's radio when that can be checked. If the client's `AP slot` and the block's `Slot ID` are both known and differ, the block is not used and the RF metrics are UNKNOWN. If the client's slot is unknown, a single block is used (the command already names the band) and several blocks are refused. If the client's slot is known and a block has a missing or unreadable `Slot ID`, that block is not used either, so the RF metrics are UNKNOWN. A single block is used only when the client's slot is unknown. **The `AP slot` label comes from Cisco's documentation of other client commands and is unverified in the 17.12 client detail output.**

A run that stops early (Ctrl-C, or an SSH failure) keeps the samples already taken, and the summary says `RESULT: INCOMPLETE` with the samples done out of the samples requested. It never says "no problems found". A command that raises (for example the connection drops) ends sampling and the run exits 1; a command the controller rejects only makes its metrics UNKNOWN. A client is reported as gone only when the client summary command worked and its output looks like a client summary.

### 4a. Likely cause (our judgement, OURS)

Above the findings the summary and `findings.txt` give a `LIKELY CAUSE` block. It adds no command and no threshold. It only groups the findings that already exist, and it never names a cause that has no finding behind it. Cisco publishes neither the grouping nor the order, so both are **OURS**.

| Cause | Findings behind it |
| --- | --- |
| connection (not connected or not in Run) | client not in Run, client not on the controller |
| coverage | weak signal (RSSI), low SNR |
| channel | busy channel, high noise, interference |
| roaming or disconnects | many associations in the log, delete events, client disappeared |
| link quality | many data retries, many Tx drops, very low rate |

Ranking rule: root causes before symptoms. The order is connection, coverage, channel, roaming, link quality. The first listed is `MOST LIKELY`, the others are `ALSO`. Link quality ranks last because lost frames and a low rate usually follow from signal or channel; it ranks first only when nothing above it has a finding. The evidence of each cause is the finding values behind it, plus these notes when they apply to it: decrypt or MIC failures (link quality) and roams between samples (roaming). A 2.4 GHz client is shown as an `Also noted` line only. Notes with no cause behind them are listed under `Also noted` and are never a cause.

Other cases:

- No findings but a key metric unknown, or the run stopped early: `LIKELY CAUSE: cannot be determined`, naming what is unknown. There is no all-clear.
- No findings and every key metric read: `LIKELY CAUSE: none found in the metrics that were read`, plus the metrics that could not be read, if any.
- Findings but some metric unknown: the causes are listed with a `Not checked (unknown)` line, because another cause may be hidden.

The verdict is one block per run, so it is not a column in `samples.csv`. Exit codes do not depend on it.

## 5. Thresholds

All values are in one table, `THRESHOLD_TABLE`, near the top of the script. Each has a strict value (the default) and a relaxed value (`--relaxed`), each with a source tag, printed in every finding:

- **CISCO**: stated on a Cisco page, read 2026-12-24.
- **UNVERIFIED**: from a Cisco page seen only as a search snippet.
- **OURS**: our choice. Cisco publishes none.

| Threshold | Unit | Strict | Relaxed |
| --- | --- | --- | --- |
| RSSI warn below | dBm | -67 (UNVERIFIED) | -80 (CISCO, RRM coverage default) |
| RSSI called poor below | dBm | -75 (OURS) | -75 (OURS) |
| SNR warn below | dB | 25 (UNVERIFIED) | 20 (OURS) |
| Channel utilisation warn above | % | 40 (UNVERIFIED, voice deployment guidance) | 80 (CISCO, RRM default) |
| Serving-channel noise warn above | dBm | -70 (CISCO, RRM default) | -70 (CISCO) |
| Interference warn above | % | 10 (CISCO, RRM default) | 10 (CISCO) |
| Data retries / packets sent above | % | 10 (OURS) | 10 (OURS) |
| Tx drops / packets sent above | % | 1 (OURS) | 1 (OURS) |
| Packets needed before judging retries/drops | packets | 100 (OURS) | 100 (OURS) |
| Rate poor at MCS or lower | MCS | 2 (OURS) | 2 (OURS) |
| Rate poor at legacy rate or lower | Mbps | 12 (OURS) | 12 (OURS) |
| Associations in log above | per hour | 6 (OURS) | 6 (OURS) |

"Poor" only changes the wording of a weak-signal finding. A warning fires when the value is strictly beyond the threshold (RSSI -67 passes, -68 warns).

Other findings: client not in the Run state (Policy Manager State), the client missing from the controller, and delete events in the log. Notes: 2.4 GHz band, decrypt and MIC failures.

To change a threshold, edit its row in `THRESHOLD_TABLE` and keep its tag honest. To add a new check, add a row, read it with `Limits(...).v("key")` in `analyse()`, and add a finding with a next step in `NEXT`. Update this table; a test fails if a threshold label is missing from this README.

## 6. Capture and share (to get the parser fixed)

1. Run with `--capture` against the affected client. It writes `raw/NN_<name>.txt`, one file per command.
2. The files are redacted, with names matched in any case and with a trailing `:` or domain suffix (`name.domain`): usernames, MAC addresses (dotted, colon, dash and bare), IPv4 and IPv6 addresses, SSID, WLAN and policy/flex/tag/profile names, AP names, controller host names and serial numbers. The same real value always gets the same placeholder, so relationships survive (for example the client MAC in the summary and the detail match). Times such as `10:22:33` and versions such as `17.12.05` are left alone.
3. **Redaction is best-effort.** Values are learned from the output itself. If the run could not identify some of them (for example the detail command failed, so the SSID was never seen), the script says so on screen. Read every file in `raw/` before you share it.
   Names are learned from labelled lines of the structured commands (detail, summary rows, auto-rf, version), from the AP name in the auto-rf command, and from fixed-shape log lines (`WLAN <name>,` and `AP <mac>, <name>`). They are not learned from free log text. **Names in layouts the script does not recognise are not found and stay in `raw/`** (for example `Previous AP: <name>` in mobility text). The script does not guess at controller formats it has not seen; it says so on screen. Add anything else site-specific with `--redact TEXT` (repeatable); those words are removed wherever they occur.
4. `--show-usernames` never affects the capture files.
5. Share the `raw/` folder, plus which controller version and what looked wrong.
6. `raw/run_info.txt` records the number of samples requested and taken, whether the run stopped early, and a manual `--band`. It holds no names.
7. Label text in the files (the words before ` : ` on a line such as `Client Username : ...`) is never changed by user masking, so a username that equals a label word (for example `Client` or `Number`) cannot alter the labels. This covers the labels the script parses (for example `Client State`, `Client MAC Address`, `Number of Packets Sent to Client`), any other multi-word label, and the `# show ...` and `# FAILED: ...` lines at the top of each file. Names, `--redact` words, MACs and IPs are still removed from them.
8. Control characters (escape codes, bell, backspace, NUL, C1 codes and bidirectional-text controls) from the controller or a capture are written as visible `\xNN` or `\uNNNN` text on screen and in every file. Tabs and newlines are kept.

### Workflow: capture, review, share, re-check

1. **Capture** with `--capture` on a run that shows the problem.
2. **Review** every file in `raw/` for names the redaction missed. Edit or `--redact` and capture again if needed.
3. **Share** `raw/` so the parser can be fixed.
4. **Re-check** with `--from-capture` after a parser fix, on the same files, to see the new result with no controller.

`--from-capture DIR` takes the run folder or its `raw/` folder. It reads `NN_label.txt` files and `run_info.txt` and nothing else (other entries are ignored and counted). The result goes through the same parsers, findings, likely-cause verdict, masking and exit codes as a live run. It prints and writes `OFFLINE RE-CHECK ... captured data may be old`. Things to know:

- The client is identified from the files (the MAC in their command lines, else the detail output). Values are the redactor's placeholders (MACs such as `0200.0000.0001`, `AP-1`, `198.51.100.1`, `USER-1`, `SSID-1`), and they parse. A folder with more than one client is an error.
- Repeat samples are read from the `_s1`, `_s2` ... labels. `run_info.txt` says how many were requested; if the original run stopped early the re-check is `INCOMPLETE` (exit 1), never an all-clear. A sample with no files at all (for example `_s2` missing between `_s1` and `_s3`) is not counted as done, and the re-check is `INCOMPLETE` (exit 1) naming it.
- A capture without `run_info.txt` (made before it existed), or whose `samples_requested` is unusable, cannot show that the original run took all its samples: a run stopped after its last saved sample looks the same as a complete one. It is read, its findings are reported, but it never gives an all-clear: `Samples taken by the original run` is a key UNKNOWN and the exit is 3.
- The log window comes from the log command in the capture. A manual `--band` is taken from `run_info.txt` unless you give `--band`. Thresholds are strict unless you pass `--relaxed`.
- A missing, empty, oversized (over 4 MB), symlinked or non-UTF-8 file makes its metrics UNKNOWN with the reason; it is never read as healthy. A folder with no capture files, or two clients, exits 1 with a message.
- File content is data only: it is never run, never used to build a path, symbolic links are not followed, and the input folder is never modified.
- Differences from the live run: the times, names (placeholders instead of real names), and the controller and software lines. The metrics, findings, verdict and exit code are the same. The crash gate and the SSH login do not apply.

## 7. Crash gate

Cisco's 17.12 release notes list bug CSCwj85091, "Controller unexpectedly reloads while running the show wireless client mac-address detail command", as resolved in 17.12.5. If `show version` reports 17.12.x below 17.12.5, the script stops (exit 1) before sending the detail command, unless you pass `--accept-crash-risk`. The gate fails closed: it also stops if the version cannot be read or parsed, or is 17.12 with no patch number. Versions written `17.12.05` are read as 17.12.5. For a readable release on another train, the script warns that the fix was not checked and continues. It does not claim other releases are affected.

## 8. Limits and privacy

- The parsers are untested against a real 17.12 controller. The detail field labels come from Cisco's 17.18 guide.
- No username lookup.
- Username masking uses one definition for every output (screen, `findings.txt`, `samples.csv`, `events.txt`, `raw/`): the usernames the controller reports on `Username` lines of the structured commands, plus the SSH login, each with the bare part of `DOMAIN\user` and `user@domain`. They are matched case-insensitively as whole words, and the value after any `user:` or `username=` text is masked too.
- What is masked: free device text (log lines, mobility text, AP and SSID names, an AP name echoed in a command, and in `raw/` everything except the values below). The username field itself is replaced whole.
- What is never altered: structured or enumerated values (client state, band, channel, protocol, rate, BSSID, IP, MAC, numbers) and the script's own wording. In `raw/` this means the values of the labelled lines the script parses (state, protocol, channel, rate, counters, RSSI, SNR, slot, radio type, utilisation) and the columns after the AP name in client summary rows. MAC and IP redaction still applies to them.
- Known trade-offs: AP names in an unrecognised layout stay in `raw/` (use `--redact`). In a multi-word `Label : value` line of a structured command the label text is kept as it is, so a username that happened to be written in that label position would stay; a single word before a colon is masked as free text. A username that is a common word (for example `Run`) or very short is also masked wherever it appears in free text, so a log line such as `state Run` reads `state <user>`. That over-masks free text but never leaks the name and never changes a structured value. A username that appears only inside a structured value is not masked there. A username the controller never reported, in a layout other than `user:`/`username=`, may be missed; use `--redact` for the capture files.
- The client device must be connected for live metrics.
- Mobility history and mobility statistics are shown raw, not judged.
- Reports describe a person's device and location. Keep them private. `ts_reports/` is in `.gitignore`.
- Usernames are masked as `<user>` in the report files and on screen unless `--show-usernames`, and as `USER-n` (or `<user>`) in `raw/` always.

## 9. Tests

```
python3 -B -m unittest discover -s troubleshooting/tests
```

The tests use a fake SSH object and made-up output in documentation ranges (`192.0.2.0/24`, `2001:db8::/32`).

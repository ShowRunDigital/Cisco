# AP replacement scripts: Cisco 9117AXI to 9166 on a Catalyst 9800

Two Python scripts for replacing C9117AXI access points with CW9166 access points on a Catalyst 9800-40 (IOS XE 17.12.5). Both talk to the controller over SSH with Netmiko.

> **Status: nothing here has been run against a real controller.** The tests use a fake controller with made-up output. See [Not verified](#8-not-verified) before you trust any of it. Preview every step, read the output, and keep a console path to the controller.

## 1. What each script does

| Script | Changes the controller? | What it does |
| --- | --- | --- |
| `ap_discovery.py` | **No.** It only sends `show` commands. | Lists the matching old APs and writes a CSV with each AP's tags, serial, mode and addressing. |
| `ap_lifecycle.py` | **Only with `--apply`.** Without it, it sends `show` commands only. | Moves each AP through six steps (`--stage`, `--verify`, `--provision`, `--cutover`, `--validate`, `--cleanup`), plus the optional recovery mode `--restore`. With `--apply` it changes AP tag mappings, AP names, AP static IPs, and at cutover the AP location and controller preferences. |

Commands the scripts send:

- Discovery: `show ap summary`, `show ap tag summary`, `show ap name <name> config general`.
- Lifecycle, read: the three above, plus `show running-config | section ^ap ....[.]....[.]....$` and `show wireless tag policy detailed AP-STAGING`.
- Lifecycle, with `--apply` only:
  - config mode: `ap <mac>` with `site-tag`, `policy-tag`, `rf-tag`, then `exit`; or `no ap <mac>`.
  - exec mode: `ap name <old> name <new>`, `ap name <name> static-ip ip-address <ip> netmask <mask> gateway <gw>`, `ap name <name> location "<location>"`, `ap name <name> controller <primary|secondary|tertiary> <controller-name> <controller-ip>`. The location and controller commands are sent at `--cutover` only, and only for populated CSV fields that differ from the live AP. Their syntax is not confirmed (see [Not verified](#8-not-verified)).
  - After each location or controller command it re-reads `show ap name <name> config general` to check the result.

Neither script runs `write memory`.

## 2. Setup

Python 3.10 or later and Netmiko 4.x.

```
cd /path/to/repo
python3 -m venv .venv
source .venv/bin/activate          # Windows: .venv\Scripts\activate
pip install netmiko
```

On the controller:

- **Account.** Use an SSH account that lands at a privileged EXEC prompt (`#`). Lifecycle exits if the prompt does not end in `#`. Discovery does not check, but `show ap ...` and `show running-config` need the rights to run.
- **Staging tag.** Before `--stage`, create a policy tag named `AP-STAGING` with **no WLAN-policy maps**. Lifecycle checks this with `show wireless tag policy detailed AP-STAGING` and refuses if it cannot read `Number of WLAN-POLICY maps : 0`. The point is that a staged AP joins but broadcasts nothing.
- **Same controller.** Use the same controller for every step. Lifecycle compares its own earlier results against live state.
- **Password.** Neither script takes a password option. Each prompts for it with no echo.

The scripts and the output files hold device data (names, serials, IPs, running-config fragments). Keep them out of git and out of tickets. The repo `.gitignore` already covers `ap_reports/`, `ap_discovery.csv`, `ap_logs/` and the temp file lifecycle writes.

## 3. Options

Check with `python3 cisco_ios/AP/<script>.py --help`. Options and defaults below match it.

### `ap_discovery.py`

| Option | If you leave it out |
| --- | --- |
| `--host HOST` | Prompts `9800 IP or hostname:`. |
| `--username USERNAME` | Prompts `SSH username:`. |
| `--model MODEL` | `C9117AXI`. A prefix, case-insensitive. Only APs whose model starts with it are exported. |
| `--limit LIMIT` | All matching APs. A value below 1 is a usage error (exit 2). With a limit you get the first N matches in `show ap summary` order. |
| `--raw` | No raw CLI output is saved. With it, `summary.txt`, `tags.txt` and one file per AP are saved next to the CSV. These are sensitive. |
| `--output OUTPUT` | `ap_reports`, relative to the directory you run from. |
| `-h`, `--help` | Prints help and exits 0. |

### `ap_lifecycle.py`

Give exactly one mode. None, or more than one, is a usage error (exit 2).

| Option | Meaning, and what happens if you leave it out |
| --- | --- |
| `--stage` | Map the new AP's wired MAC to `AP-STAGING` before it is plugged in. |
| `--restore` | Optional recovery for one named batch of offline replacements. Return production tags to staging before reconnecting. |
| `--verify` | While the new AP is joined: check its model, serial and software, rename it `STG-<MAC>`, record its serial in the CSV. |
| `--provision` | After the staged unit is unplugged: give its MAC the real site, policy and RF tags. |
| `--cutover` | At the destination, old AP removed: rename the new AP to the old name, set the static IP if the old one had one. |
| `--validate` | Read-only comparison of identity, tags, mode and addressing. Combining it with `--apply` stops with an error. |
| `--cleanup` | After acceptance: delete the old AP's `ap <mac>` tag block. |
| `--csv CSV` | `ap_discovery.csv` in the current directory. |
| `--host HOST` | Prompts `WLC IP or hostname:`. |
| `--username USERNAME` | Prompts `SSH username:`. |
| `--only ONLY` | All rows that have a `New_Ethernet_MAC`. Repeat for several APs. Give the **old AP name**, exact case. A name that is not in the CSV, or has no `New_Ethernet_MAC`, stops the run before it connects. |
| `--batch LABEL` | No batch filter: all rows that have a `New_Ethernet_MAC`. Repeat for several batches. Selects rows whose `Batch` cell equals the label, exact case, after trimming spaces (`1` is not `01`). Combined with `--only`, a row must match both. See [Running one batch](#running-one-batch). |
| `--image IMAGE` | No version pinned. Required for `--verify --apply`. In `--verify`, `--cutover`, `--validate` and `--cleanup`, a given value must equal the AP's reported version exactly (those modes also always require the version to look like `17.12.5.41`). `--stage` and `--provision` ignore it. |
| `--apply` | Preview only: shows the commands and recovery commands, changes nothing. Controller writes require a confirmation phrase. A failed verify apply can invalidate stale CSV evidence before the prompt (see Step 4). |
| `-h`, `--help` | Prints help and exits 0. |

## 4. The CSV

### Where it comes from

Discovery writes `ap_reports/<YYYYMMDD_HHMMSS_microseconds>/ap_discovery.csv` (under `--output` if you set it). It never overwrites an earlier run. The same folder holds `run.txt` (a summary) and, with `--raw`, the raw output.

Lifecycle's default is `ap_discovery.csv` in the **current directory**. Discovery does not write there, so either pass `--csv ap_reports/<timestamp>/ap_discovery.csv` every time, or copy the file somewhere and run from that folder. Lifecycle creates `ap_logs/` next to the CSV it reads, and writes its backups and logs there.

Do not re-run discovery and expect your edits to carry over. A new run writes a new file with `New_Ethernet_MAC`, `New_Serial` and `Batch` blank.

### What you fill in

| Column | Who writes it | Notes |
| --- | --- | --- |
| `New_Ethernet_MAC` | **You.** | The wired Ethernet MAC of the replacement 9166. Accepted as `0010.2030.4060`, `001020304060`, `00:10:20:30:40:60` or `00-10-20-30-40-60`. Must be a unicast, non-zero MAC. **Leave it blank for any AP you are not replacing yet.** Blank rows are skipped. |
| `Verified_Staging` | **Automatic.** | Appended by `--verify --apply` after a fresh controller check confirms the exact staging name, Ethernet MAC, serial and staging tags. Keep this column with the CSV. Never populate it by hand. |
| `New_Serial` | **`--verify --apply`** writes it from the serial the new AP reports. | You do not need to fill it. `--provision` refuses a row where it is blank. `--cutover`, `--validate` and `--cleanup` require the live serial to equal it. If you fill it by hand, `--verify` requires the live serial to match. |
| `Batch` | **You**, optional. | Column D, right after `New_Serial`. Blank by default; discovery never fills it. Type any label you like for your own grouping, such as `1`, `2`, `HQ-01` or `Hartford-01`. There is no format rule. Lifecycle does not require the column, and an older CSV without it works as before. Only `--batch LABEL` uses it, to pick rows; without `--batch` it is ignored. `--verify --apply` keeps every row and column, `Batch` included, when it rewrites the CSV, whatever batch you ran. Re-running discovery writes a new file with `Batch` blank. |

Do not edit any other column (`Batch`, above, is yours). The other columns are discovery's record of the old AP, and lifecycle checks the live controller against them. Other columns: `AP_Name`, `Model`, `Ethernet_MAC`, `Radio_MAC`, `State`, `Site_Tag`, `Policy_Tag`, `RF_Tag`, `Tag_Source`, `Misconfigured`, `Review`, and the detail fields (`Serial`, `Location`, `Mode`, `IP`, `IP_Method`, `Mask`, `Gateway`, `Join_Profile`, `Software`, `Power`, and primary, secondary and tertiary controller name and IP).

### What makes lifecycle refuse

Whole file (nothing runs):

- A required column is missing, or a header is duplicated. Required: `AP_Name`, `Model`, `Ethernet_MAC`, `New_Ethernet_MAC`, `New_Serial`, `Serial`, `Site_Tag`, `Policy_Tag`, `RF_Tag`, `Mode`, `IP`, `IP_Method`, `Mask`, `Gateway`, `Tag_Source`, `Review`.
- A malformed row (wrong number of cells).
- Any row, mapped or not, with a blank or duplicate `AP_Name` (case-insensitive), an invalid `Ethernet_MAC`, an invalid non-blank `New_Ethernet_MAC`, a MAC used twice anywhere in `Ethernet_MAC` or `New_Ethernet_MAC`, or a static IP repeated.
- No row has a `New_Ethernet_MAC`, or `--only` names an AP that does not.
- With `--batch`: the CSV has no `Batch` column, a label is empty, or a label matches no row that has a `New_Ethernet_MAC` (even if another label does match), or an `--only` name is not in the selected batch. See [Running one batch](#running-one-batch).

Row (only rows with a `New_Ethernet_MAC`, and in `--only` and `--batch` if you used them):

- `Model` does not start with `C9117AXI`.
- `Tag_Source` is not `Static`. Lifecycle works by writing `ap <mac>` blocks, so it only handles APs that are statically tagged.
- `Review` has any note other than `Missing Location` and `Static IP - plan address handoff`. Notes are separated by ` | `; empty, either note alone, or both together pass (this follows the change in #44). Anything else, such as `Registration unverified` or `Missing IP, Location`, blocks the row. Discovery fills `Review` when it sees something odd (see [the checks list](#discovery-review-messages)). Fix the cause and re-run discovery. Blanking the cell by hand overrides discovery's finding, so only do that after you have looked at the reason yourself.
- The policy tag is `AP-STAGING`.
- A tag or AP name contains characters other than letters, digits and `_ . : -`.

One blocked row stops the whole run before any change is sent. Use `--only` to isolate it. The whole-file checks above also cover rows outside the batch, so a CSV error in another batch still stops a batch run.

### Excel

- **Close Excel before every lifecycle run, and while `--verify --apply` runs.** Lifecycle compares the file's bytes before and after each step and stops with `CSV changed during execution` if they differ. `--verify --apply` replaces the file, which also fails while another program has it open on Windows.
- **Save as CSV, not XLSX.** Prefer "CSV UTF-8". The scripts read and write `utf-8-sig`.
- **Excel can change values.** It can drop leading zeros, turn text that looks like a number or date into one, or rewrite quoting. Lifecycle rejects malformed MACs and IPs, but cannot see a value that was changed into another valid-looking one. After saving, open the file in a text editor and read the MACs, IPs and serials.
- Discovery puts a `'` in front of any device-supplied value that starts with `=`, `+`, `-` or `@`, so Excel does not evaluate it as a formula. The apostrophe is real text in the file. Lifecycle strips that one discovery-added apostrophe (an apostrophe followed by `=`, `+`, `-` or `@`) from `Location` before comparing or applying it, so `'-Lab 1` is applied as `-Lab 1`. An apostrophe anywhere else in a location is kept. Lifecycle's location character check still rejects `=`, `+` and `@`, so a location starting with those needs manual handling.

<a id="discovery-review-messages"></a>
Discovery `Review` messages: `WLC reports tag misconfiguration`, `No verified tag row for name and Ethernet MAC`, `Duplicate name or Ethernet MAC`, `Skipped CLI lookup for unusual AP name`, `Detail lookup failed: <ErrorType>`, `Missing or mismatched detail name`, `<Tag> changed during scan`, `Registration unverified`, `Missing <fields>` (any of `Site_Tag`, `Policy_Tag`, `RF_Tag`, `Mode`, `Serial`, `IP`, `IP_Method`, `Location`), and `Static IP - plan address handoff`. Lifecycle accepts only `Missing Location` and `Static IP - plan address handoff`. A populated `Location` is applied at `--cutover` (see step 6); a missing one is simply skipped. Note that discovery lists the missing fields as one note, for example `Missing IP, Location`, which is **not** accepted. Only `Missing Location` exactly is.

## 5. Workflow

Run everything from the repo root, with the venv active. Use `CSV=ap_reports/<timestamp>/ap_discovery.csv` below as a stand-in for your path.

Every lifecycle step is the same shape: run it **without** `--apply` first and read it, then run with `--apply` and type the phrase. The phrase is the mode in capitals, a space, and the number of APs that will change, for example `STAGE 1`. Anything else cancels and exits 1. APs that need no change are reported `PASS / no change` and are not counted. Add `--only AP-OLD-01` to every command to pilot one AP.

<a id="running-one-batch"></a>
### Read-only inventory across two controllers

Use two distinct WLC management addresses. Authenticate separately using the same username. Use `--batch` or `--only` to restrict the mapped rows. Omit both for all mapped replacements.

```text
python ap_lifecycle.py --audit --host 192.0.2.9 --peer 192.0.2.10 --csv ap_discovery.csv
```

The script uses show commands and writes a timestamped local report under `ap_logs`. Keep the CSV and reports private. Check the number of replacements against inventory. No controller settings or inventory rows change. Snapshots are sequential, so recheck a moving AP that appears twice or nowhere.

- **Listed_on** identifies which AP summary contained the wired MAC. Check State, Name, Active_policy, Source and Misconfigured for each controller. Investigate registrations on the unexpected WLC or any misconfigured tags first.
- **Mapping** compares a static running-config block with the CSV production tags or the staging tags. Absent indicates no matching block in a parsed configuration. Unknown means no blocks were parsed. Check tag definitions separately.
- **Primary** comes from a registered device with matching identity and serial. **Verified_Primary** is historical evidence recorded at verification. An offline replacement with no evidence needs a live check to establish its preference. A controller-side MAC mapping cannot establish that preference.

### Running one batch

Fill the `Batch` column by hand (for example `pilot`, `1`, `2`), then add `--batch LABEL` to every command of a step, preview and apply alike. Repeat it to run several batches together. Without `--batch` every row with a `New_Ethernet_MAC` is processed, as before.

```
python3 cisco_ios/AP/ap_lifecycle.py --stage --csv $CSV --host <controller-ip> --batch pilot
python3 cisco_ios/AP/ap_lifecycle.py --stage --csv $CSV --host <controller-ip> --batch pilot --apply
```

- The match is exact and case-sensitive on the trimmed cell; there is no partial or numeric matching.
- With `--only` too, a row must satisfy both. An `--only` name outside the selected batch stops the run.
- It stops before it connects to the controller if the CSV has no `Batch` column, a label is empty or only spaces, or any label matches no row with a `New_Ethernet_MAC`.
- Rows in the batch with no `New_Ethernet_MAC` are not processed. They are named (old AP name) in a warning shown in the preview and before the confirmation phrase, and written to the log. The run goes on.
- The log and output show `Batch filter: ...` at the top.
- Whole-CSV checks and per-row checks are unchanged, so an error in a row outside the batch still stops the run. `--verify --apply` rewrites the whole CSV, not only the batch.
- A batch run is not all-or-nothing on the controller. See [After a stopped run](#after-a-stopped-run).

Each apply step re-reads the controller and re-builds its plan for each AP. If anything changed since the preview, it stops with `Live state changed. Preview again.`

### Step 1. Discovery (old APs online)

```
python3 cisco_ios/AP/ap_discovery.py --host <controller-ip> --limit 3
```

Exit 0 is clean. Exit 2 means look at `run.txt` and the `Review` column. **An AP with a static IP always gets the note `Static IP - plan address handoff`, so a fleet with any static-IP AP exits 2. That is expected, and lifecycle accepts that note.**

### Step 2. Fill in the CSV

Enter `New_Ethernet_MAC` for the APs you are replacing. Save as CSV. Close Excel. Pass `--csv` to everything that follows.

### Step 3. Stage

Physical: the new AP is **not** connected yet, or at least not joined.

Preconditions: the old AP is joined and registered, its live name, model, serial, tags (Static, not misconfigured) and addressing match the CSV, `AP-STAGING` has zero WLAN-policy maps, and the new MAC is not on the controller. The row's CSV `IP`, `Mask` and `Gateway` must be valid for both DHCP and static rows: `IP_Method` is `DHCP` or static, `Mask` is a dotted contiguous netmask with prefix 30 or shorter, `IP` and `Gateway` are usable hosts of that subnet, and `IP` differs from `Gateway`. Otherwise the row is `BLOCKED` and the message names the field. Discovery does not flag a blank `Mask` or `Gateway`, so this is where it is caught. CSV `Mode` must be non-empty and equal (any case) to the old AP's live mode. For a DHCP row the old AP must be live DHCP with an address that is a usable host in the CSV subnet (it may differ from the CSV `IP`), not the gateway, with live mask and gateway equal to the CSV. Static rows keep the existing comparison. The prefix must be between /8 and /30. For a static row, stage also refuses if another joined AP (any AP other than the old one) already shows the CSV `IP` in `show ap summary`; this only sees APs that are joined. A DHCP AP whose current live address is outside the CSV subnet (for example after a VLAN change) is refused at stage. Stage looks only at the CSV and the old AP; the replacement's lab network is never checked here. `--verify` and `--provision` do not apply the DHCP CSV checks above (a DHCP row with a blank `Mask` or `Gateway` still passes them); static rows still go through the existing static IP, mask and gateway validation there. The old AP's `ap <mac>` block on the controller must exist, contain only the three tag lines, and match the CSV tags. If the new MAC already has a block, it must hold the staging tags exactly; any other tags refuse the row. A block that is already staged gives `PASS / no change`. `--image` is ignored here.

What changes: a new `ap <new-mac>` block with `site-tag default-site-tag`, `policy-tag AP-STAGING`, `rf-tag default-rf-tag`. Recovery: `no ap <new-mac>`.

```
python3 cisco_ios/AP/ap_lifecycle.py --stage --csv $CSV --host <controller-ip> --only AP-OLD-01
python3 cisco_ios/AP/ap_lifecycle.py --stage --csv $CSV --host <controller-ip> --only AP-OLD-01 --apply
```

### Optional recovery before reconnecting provisioned APs

Keep replacements unplugged. Close Excel. Use the same WLC and CSV. `--restore` requires exactly one distinct batch label and targets every mapped member unless narrowed with repeated `--only` original AP names. Review the preview list against the physical units. Blank replacement MACs are skipped with a warning.

```
python3 cisco_ios/AP/ap_lifecycle.py --restore --csv $CSV --host <controller-ip> --batch lab1 --only AP-OLD-01
```

Append `--apply` and confirm `RESTORE <count>` for the planned rows. The original must still be joined and match inventory. Each replacement must be offline on this controller with its expected production tags or staging tags. The script checks that AP-STAGING has zero WLAN mappings. Any failed preflight blocks the selection. Apply rechecks each row and reads back tag changes. A mid-run error can leave earlier rows changed. Keep units offline and preview again.

Restore sets only the replacement MAC's tags to default-site-tag, AP-STAGING and default-rf-tag. It keeps serial numbers and backs up the CSV before clearing existing Verified_Staging records for selected replacements, even those already staged. No name or IP changes occur. Review the running configuration before saving. Repeat the restore preview and expect PASS / no change for each intended row before plugging in. Run verify with the same selection and image while joined, disconnect, then provision again. This does not guarantee controller discovery or registration.

### Step 4. Verify

Physical: connect the new 9166 to a switch port where it gets a DHCP address and can reach the controller. Wait for it to join.

Preconditions: everything from step 3 still holds, the new AP is joined and registered with a model starting `CW9166`, it carries the staging tags, and its addressing is DHCP. The script reads its serial and software version. It does **not** upgrade the AP.

**Retry protection.** A preview leaves the CSV unchanged. With `--verify --image <version> --apply`, a failed row check backs up the CSV and clears stale `Verified_Staging` values for failed rows and pending renames, even before the controller confirmation prompt. Already provisioned rows matching their production tags are excluded. After confirmation the script clears prior evidence for the planned verification rows together, then restores each record only after a successful live name and serial check. If interrupted, keep the APs connected and verify the outstanding rows again. If the CSV could not be saved, inspect it before proceeding.

Running `--verify` again on a row that is already done (the AP already named `STG-<MAC>`) does **not** show `PASS / no change`. It shows an empty `exec:` plan. With `--apply` it still asks for `VERIFY <n>`, copies the CSV to a new `_before_verify.csv`, sends no command, and rewrites the CSV. Harmless, but do not read it as a sign that something changed on the controller.

What changes: the AP is renamed `STG-<MAC in capitals, no dots>`, and its serial is written to `New_Serial` in the CSV. Before it writes, it copies the CSV to `ap_logs/<stamp>_before_verify.csv`. The CSV is replaced through a temp file.

Preview first and note the `software=` value it prints. Then apply with that exact value:

```
python3 cisco_ios/AP/ap_lifecycle.py --verify --csv $CSV --host <controller-ip> --only AP-OLD-01
python3 cisco_ios/AP/ap_lifecycle.py --verify --csv $CSV --host <controller-ip> --only AP-OLD-01 --image <software-version> --apply
```

The rename is the only command sent. Check the `New_Serial` in the CSV against the label on the unit.

### Optional preferred controller during verification

For replacements already registered under staging tags on the intended WLC, use its exact CLI hostname and the IPv4 address used to connect. Example values below are fictional.

```text
python ap_lifecycle.py --verify --host 192.0.2.9 --primary WLC-A 192.0.2.9 --batch example --image 17.9.4.27 --csv ap_discovery.csv
```

Preview first. Append `--apply` and confirm the selected rows. This sets a preference. It does not disable fallback or add a backup controller. It cannot move APs from a different WLC or set a preference on unplugged APs. If the primary is already assigned as a secondary or tertiary on the replacement or in the CSV, resolve the role conflict before proceeding. Confirm the backup controller has the intended tag definitions and policies independently.

The script renames first if needed and reads back the primary name and address. A primary change may reset CAPWAP. If readback fails, wait for registration, inspect the current AP and repeat the same preview and apply. Never skip verification after a failed readback.

On success, only selected rows receive `Replacement_Primary_WLC` and `Replacement_Primary_IP`. The original primary columns remain unchanged. The staging record includes the replacement preference and offline provisioning checks that evidence. Later verify runs reuse the preference and require the matching WLC. Cutover uses it in place of the original primary while retaining the usual backup role checks. Validate and cleanup enforce it. Rows without an override keep the original workflow.

### Step 5. Provision

Physical: **unplug the staged 9166** so it leaves the controller. The old AP stays in service.

**Rename check.** Before moving a MAC from staging to production, preview and apply both require a matching `Verified_Staging` value (`STG-<MAC>/<serial>`). A typed serial alone cannot advance the row. One missing or mismatched confirmation blocks the selected batch before any changes. For older staged rows, run `--verify --image <version> --apply` while joined under AP-STAGING, even if already named correctly. Then disconnect and preview provisioning again. A new stage assignment or verification retry clears previous evidence before executing that row, backing up the CSV first.

This records the last confirmed name. Offline APs can change after verification, and the CSV is editable. Already provisioned rows with matching tags remain read-only and print a warning if the confirmation is missing or mismatched. The live cutover checks still apply.

Preconditions: the new AP is not joined, `New_Serial` is filled, the old AP is still joined and unchanged (including its `ap <old-mac>` block, which must still match the CSV), and the new MAC's block holds either the staging tags or already the production tags (then `PASS / no change`). `--image` is ignored here.

What changes: the new MAC's block gets the production tags from the CSV. Recovery: put the staging tags back.

```
python3 cisco_ios/AP/ap_lifecycle.py --provision --csv $CSV --host <controller-ip> --only AP-OLD-01
python3 cisco_ios/AP/ap_lifecycle.py --provision --csv $CSV --host <controller-ip> --only AP-OLD-01 --apply
```

### Step 6. Cutover

Physical: **unplug the old AP** and install the 9166 at its location, on the old AP's switch port. Wait for it to join. If the old AP used a static IP, make sure that address is free and excluded from DHCP.

Preconditions:

- The old AP is not on the controller, and no other AP has the old name.
- The old AP's `ap <old-mac>` block still exists and matches the CSV. **Running `--cleanup` before `--cutover` therefore blocks cutover.**
- The new MAC's block holds the production tags (run `--provision` first).
- The new AP is joined and registered, with the production tags (Static, not misconfigured).
- Its serial equals `New_Serial` and its name is `STG-<MAC>` or already the old name.
- Its mode equals the CSV `Mode`.
- DHCP rows: it holds a DHCP address that is a usable host in the CSV's subnet (`IP` and `Mask`), is not the gateway, and comes with the CSV's `Mask` and `Gateway`. The address may differ from the CSV `IP`. A blank or invalid `IP`, `Mask` or `Gateway` in the CSV, or a missing value on the live AP, blocks the row and nothing is sent. Static rows: either it holds a DHCP address in the CSV's subnet with the CSV's gateway and mask (the script sends the static-IP command), or it is already static with IP, mask and gateway equal to the CSV (no IP command is sent). No other AP may use the target IP.

Before any change, cutover (preview and apply) checks the row's target tags on the controller and stops, naming the tag, if either check fails:

- `show wireless tag policy detailed <policy>` must show `Policy Tag Name : <policy>` and a `Number of WLAN-POLICY maps` count of at least 1.
- `show wireless tag site detailed <site>` must show `Site Tag Name : <site>`.

No RF tag or FlexConnect profile check is made (the live Misconfigured=No check covers the RF tag). Other modes do not send these commands for production tags.

Cutover restores the original hostname first. It then copies the descriptive `Location` and the configured controller name and IPv4 address pairs (using the verified replacement primary when present), in tertiary, secondary, primary order. It skips blank or default locations. A single pair of surrounding double quotes is accepted in location data. Embedded quotes and unsupported characters block planning. Incomplete controller pairs block the preview. If the CSV leaves a controller role unset but the replacement reports a configured name or IP, cutover, validation and cleanup stop for review. Compare the intended preferences with the live AP before proceeding. The script never clears an unexpected controller automatically. Review these fields before the maintenance window, particularly if the preferred controller differs from the current one.

The script checks the AP identity and reads back each changed setting before proceeding. After an interruption, run the same `--cutover` preview without `--apply` and confirm only the remaining changes are listed. If the AP moves controllers or a readback fails, check where the AP joined and review its live configuration before retrying. The log records previous preferences for manual recovery. Both `--validate` and `--cleanup` require the populated settings to match. These changes have been tested with a simulated controller only.

For static addressing the last command is `ap name <name> static-ip ip-address <ip> netmask <mask> gateway <gw>`. The script re-reads name and serial and checks a fresh AP summary for another joined AP using the target address immediately before sending the IP command. Cutover, validation and cleanup also check for conflicts when the replacement already has the static address. This check covers joined APs on this WLC only. Confirm address availability independently and keep the original disconnected. A summary check cannot reserve an address. It does not read the address back afterwards. The AP is expected to drop and rejoin on the new address.

```
python3 cisco_ios/AP/ap_lifecycle.py --cutover --csv $CSV --host <controller-ip> --only AP-OLD-01
python3 cisco_ios/AP/ap_lifecycle.py --cutover --csv $CSV --host <controller-ip> --only AP-OLD-01 --apply
```

### Step 7. Validate

Physical: wait for the AP to rejoin. Read-only; no `--apply`.

It checks the same things as cutover (including the DHCP subnet, mask and gateway check) and also requires the name to be the old name and the addressing to be final. A pass prints `PASS / no change` and `Read-only run complete.` If the old AP's block is still on the controller, it must still match the CSV.

```
python3 cisco_ios/AP/ap_lifecycle.py --validate --csv $CSV --host <controller-ip> --only AP-OLD-01
```

### Step 8. Cleanup

Preconditions: you have accepted the AP in service and the rollback window is closed. All the validate checks pass. The DHCP subnet, mask and gateway check applies here too.

What changes: `no ap <old-mac>`, which removes the old AP's static tag block. If it is already gone, the row is `PASS`. Recovery: re-create the block with the production tags (the script prints the commands).

```
python3 cisco_ios/AP/ap_lifecycle.py --cleanup --csv $CSV --host <controller-ip> --only AP-OLD-01
python3 cisco_ios/AP/ap_lifecycle.py --cleanup --csv $CSV --host <controller-ip> --only AP-OLD-01 --apply
```

Finally, save the controller configuration under your change process.

## 6. Exit codes, logs, recovery

### Exit codes

| Script | 0 | 1 | 2 |
| --- | --- | --- | --- |
| `ap_discovery.py` | Clean run. | Run failed (including no matching APs, and unreadable summary output). | Finished, but the AP count did not match or at least one row has a `Review` entry. Also argparse usage errors, such as `--limit 0`. |
| `ap_lifecycle.py` | Preview or apply finished, or nothing to do. | Anything stopped: a blocked row, a failed check, a wrong confirmation phrase, `--validate --apply`, Ctrl-C, a controller error. | Usage error from argparse (for example no mode given). |

On exit 1 lifecycle prints `STOPPED: <ErrorType>: <reason>. Check live state before rerunning.` on stdout.

### Files written

| File | Written by | Contents |
| --- | --- | --- |
| `ap_reports/<timestamp>/ap_discovery.csv` | discovery | The CSV. |
| `ap_reports/<timestamp>/run.txt` | discovery | Counts, tag sources, warnings. |
| `ap_reports/<timestamp>/*.txt` | discovery `--raw` | Raw CLI output. |
| `<csv folder>/ap_logs/<stamp>_<mode>.log` | lifecycle | Everything it printed: commands, manual recovery commands, results. Contains serials and IPs. |
| `<csv folder>/ap_logs/<stamp>_before_verify.csv` | lifecycle `--verify --apply` | Copy of the CSV made before it is rewritten. |
| `<csv folder>/ap_logs/<stamp>_before_stage.csv` | lifecycle `--stage --apply` | Copy of the CSV made before it is rewritten, only when a selected row already has a `Verified_Staging` value to clear. |
| `<csv folder>/ap_logs/<stamp>_before_restore.csv` | lifecycle `--restore --apply` | Copy of the CSV made before it is rewritten, only when a selected row already has a `Verified_Staging` value to clear. |
| `<csv folder>/.<stamp>.tmp` | lifecycle `--verify --apply`, and `--stage` or `--restore --apply` when they clear `Verified_Staging` | Temporary file, normally replaced at once. If a run stops at that moment it can stay. Delete it by hand. |

<a id="after-a-stopped-run"></a>
### After a stopped run

After confirmation, lifecycle checks the entire selection again before the first controller write, then checks each planned AP immediately before its turn. A change in a later row during confirmation can stop the batch before any controller writes. If a command or per-row check fails mid-run, the log lists completed command sequences, the current AP to inspect and unstarted APs. A completed sequence still needs validation after rejoin. A lost connection may leave part of the current row applied. There is no automatic rollback.

1. **Check live state first.** Do not assume the failing command did or did not take effect. Look at the AP on the controller (`show ap summary`, `show ap name <name> config general`, `show ap tag summary`, `show running-config | section ^ap`).
2. **Preview the same step again.** The preview works from live state. Rows already done show `PASS / no change`; rows still to do show their commands. Earlier rows in a batch are not rolled back.
3. **Manual recovery.** Each previewed action prints `Manual recovery (check state first): ...`. These are written to the log too. Use them only after step 1.
4. If `--verify` stopped with `CSV changed; review staging record before rerun`, the rename may have happened but the serial was not saved. Open the CSV, confirm what changed, then run `--verify` again; it will not rename a second time.
5. The scripts never retry a disruptive command.
6. **Nothing is saved to startup-config.** The script never runs `write memory`. Save under your change process once you are happy, and consider what a controller reload before then would do to the changes.

## 7. Modifying the scripts

Function and constant names, no line numbers. Search for them. `AP/ap_discovery.py` and `AP/ap_lifecycle.py` do not import each other, so each change has to be made in both where listed.

| To change | Where | Also change |
| --- | --- | --- |
| **Old AP model** (default `C9117AXI`) | Discovery: the `--model` default and help text in `main()`; docstring. No code change is needed to *use* another model with discovery, just `--model`. Lifecycle: `read_csv` (the `startswith("C9117AXI")` check and the `expected static-tagged C9117AXI` message, one place); `plan` (`c.joined(old, target, "C9117AXI")`, one place); docstring. | Discovery's `--model` does **not** change lifecycle. The old-model prefix is hard-coded in `read_csv` and in `plan`. Tests: `old_ap()` model in `test_ap_lifecycle.py`; `write_csv` model; `make_outputs` / `summary_text` in `test_ap_discovery.py`. |
| **New AP model** (`CW9166`) | Lifecycle `plan`: `c.joined(new, current, "CW9166")`, the only place. `Controller.joined` compares with `startswith`. | Tests: `FakeController.join_new` model (`CW9166I-B`). |
| **Staging tag name** (`AP-STAGING`) | Lifecycle: constant `STAGE`; `Controller.empty_policy` (the command string and **both** regexes contain the name). | Lifecycle, every literal: the module docstring (two lines), `STAGE`, and in `Controller.empty_policy` the command string, the `Policy Tag Name` regex and the error message. `read_csv` and `plan` use `STAGE[1]`, no edit needed. Tests, three places: the `STAGING` tuple, `FakeController.show` (the command string and the `Policy Tag Name : AP-STAGING` output), and the expected `"policy-tag AP-STAGING"` command list in `test_stage_to_cleanup_sends_exact_commands`. Also this README. Checked by renaming the tag in a scratch copy: with the test's expected command left alone, that test fails; with all of the above changed, the lifecycle tests pass. |
| **Default tag names** (`default-site-tag`, `default-policy-tag`, `default-rf-tag`) | Lifecycle: constant `DEFAULT`. `STAGE` takes its site and RF tags from it; `mapped` uses it for any tag line missing from an AP block. | Tests: `FakeController.block_tags` uses `ap_lifecycle.DEFAULT`, but the `STAGING` tuple is typed out by hand and must be edited too. |
| **Software version label or format** | Discovery: `FIELDS["Software"]` (list of accepted labels). Lifecycle: `general`, the `version=get(...)` line (labels must be lower case, spaces single). Version pattern: the `re.fullmatch(r"\d+\.\d+\.\d+...")` check in `plan`. | Both parsers read the same `show ap name <n> config general` output but are separate code. Update both. Tests: `detail_text` (discovery), `FakeController.show` (lifecycle) and the `IMAGE` constant. |
| **A parser that does not match your output** | Discovery: `SUMMARY`, `TAGS` (regexes), `parse_summary`, `parse_tags`, `details`, `FIELDS`. Lifecycle: `inventory` (summary regex and `Number of APs` count), `blocks` (running-config), `Controller.joined` (it splits `show ap tag summary` and requires columns 6 and 7 to be exactly `No`, `Static`), `general`, `Controller.empty_policy`, `Controller.snapshot` (the `show running-config | section` pattern). | Run with `--raw` and compare with the regex. Update the fake output in the tests to the real format, **then** fix the parser. |
| **Add a CSV column** | Discovery: `COLUMNS`; add to `FIELDS` if it comes from `config general` or to `TAG_FIELDS` if it is a tag. Lifecycle: add to `REQUIRED` only if it must be present; extra columns are accepted and kept when `--verify --apply` rewrites the file (`Batch` is such a column). Use it in `read_csv` or `plan`. | Tests: `HEADERS = ap_lifecycle.REQUIRED` and `write_csv` in lifecycle; the `rows()` checks in discovery. A discovery-only column is not seen by lifecycle unless it is read there. |
| **Add an address method or check** | Lifecycle: `addressing` (it decides DHCP or static from `IP_Method` and the live method from `general`, and builds the static-ip command). Also `read_csv` (the `"static" in IP_Method` duplicate-IP check), the cutover branch in `plan` (the "another AP uses address" check), and the verify branch (`"Expected DHCP"`). Discovery: `collect` (the `"static"` review message). | Tests: `old_ap()` / `join_new` methods and `STATIC_CMD`. |
| **Timeouts** | Discovery: `read_timeout=120` in `collect`'s `show`. Lifecycle: `read_timeout=120` in `Controller.show`; `read_timeout=90` in `execute` (`send_config_set`). Connection timeouts are Netmiko defaults. | Tests do not check timeouts. The fakes accept `**kwargs`. |
| **`device_type`** | `device_type="cisco_ios"` in `main()` of **both** scripts. | Not covered by tests, since `main()` is never called. |
| **Temp name prefix** (`STG-`) | Lifecycle `plan` (`temp = "STG-" + ...`). | Tests: `TEMP`. |
| **A new command** | Lifecycle: `plan` and `execute`. | `FakeController` must handle it (below). |

### Running the tests

From the repo root:

```
python3 -m unittest discover -s cisco_ios/AP/tests
```

These need no Netmiko and no network. Some tests call `git check-ignore`, so run them inside the repo with git available. The repo's CI workflow runs only `cisco_ios/cat9300/tests`, so these tests do not run on a pull request. Run them yourself.

### The fake controller

- Lifecycle tests use `FakeController` in `tests/test_ap_lifecycle.py`. Tests call `ap_lifecycle.run(...)` directly with it, not `main()`. It keeps a table of APs and a running-config table, and answers each `show` command by exact string match. **Any command it does not know raises `AssertionError: Unexpected command`.**
- If you add or change a `show` command, add or change its branch in `FakeController.show`.
- If you add a change command, handle it in `send_command` (exec) or `send_config_set` (config), so the fake's state moves as the real device would. Tests assert on `changes` (what was sent) and `reads`.
- If you change an output format the script parses, change the text the fake returns.
- Discovery tests use `FakeSSH`, which looks up the exact command string in a dictionary. A new command raises `KeyError` until you add it to `make_outputs`.
- The fake output is written by hand from the script's own parsers. It is not captured from a controller, so a passing test shows the script agrees with the fake and nothing more.

### Safety checks to keep

| Check | Why |
| --- | --- |
| In `run`: all selected rows must pass planning before controller changes are submitted. | A partial batch leaves APs half-moved. |
| In `run`: the typed phrase, then for each AP a CSV byte comparison and a fresh `plan()` that must equal the previewed action. | Stops the script acting on a preview that is out of date or on a file you have since edited. |
| In `plan`: the original AP's tag block must exist and equal the CSV tags (except `cleanup` and `validate` after the block is gone). | It is the record of how the old AP was tagged, and the way back. `test_original_block_required_outside_cleanup_and_validate` guards it. |
| `mapped`: any line in an AP block other than the three tags blocks the row. | Prevents `no ap <mac>` from deleting settings the script does not know about. |
| `Controller.empty_policy`. | Stops an unverified staging tag from broadcasting SSIDs. |
| `plan`: the new MAC must not be any live AP's **radio** MAC (checked in every mode). In `stage` and `provision` it must also not be joined at all. | Avoids mapping a MAC that belongs to a working AP; and keeps staging and provisioning off an AP that is already live. |
| `plan`: serial checks (`Serial`, `New_Serial`), name checks, "old AP not online" before cutover. | Makes sure the AP being renamed or given an IP is the one you think it is. |
| `inventory`: the `Number of APs` count must equal the parsed rows. | A parser that silently drops APs would make every later check meaningless. |
| `Controller.show`: stops on `%` error lines or `--More--`. | An error from the controller must not be read as empty output. |
| `read_csv`: `Review` and `Tag_Source` checks, duplicate checks. | Keeps flagged or ambiguous APs out of a change. |
| `execute`: confirming the name and serial before the static IP command, and tag readback after config. | A wrong-AP IP change can cut it off from the controller. |
| Discovery `collect`: the leading `'` on `=`, `+`, `-`, `@` values. | CSV injection when the file is opened in Excel. |

## 8. Not verified

- **Nothing has been run against a real controller.** No 9800, no 9117AXI, no 9166, no IOS XE 17.12.5.
- **Parsers and field labels are untested against real output.** The regexes, the label lists in `FIELDS` and `general`, the `show ap tag summary` column layout, the `show running-config | section` result and the `Number of WLAN-POLICY maps` line are written from expectations, and the tests feed them text made up to match.
- **Unknown whether `ap name <old> name <new>` or `ap name <name> static-ip ...` prompts for confirmation or reboots the AP.** The script sends each with no answer and treats a `%` line as an error. The syntax was checked on 2026-12-23 against the current Cisco 9800 command reference (https://www.cisco.com/c/en/us/td/docs/wireless/controller/9800/command-reference/b_wireless_cr.pdf). That document is not release-specific, so it does not confirm 17.12.5 behaviour. The recovery commands `ap name <a> name <b>` and `ap name <n> no static-ip` were found in the same reference (syntax only, never run on a controller). No reference entry was found for `no ap <mac>`; it is assumed to be the standard `no` form of the `ap <mac>` command.
- Whether `device_type="cisco_ios"` works cleanly against a 9800.
- `main()` in both scripts (argument handling, prompts, the privileged-prompt check, connection) is not covered by any test. Only the lifecycle `--help` is tested (`HelpWithoutNetmiko`). Discovery's is not.
- **The location and controller commands and their readback are unconfirmed.** The syntax of `ap name <name> location "<location>"` and `ap name <name> controller <role> <name> <ip>`, and the labels read back from `show ap name <name> config general` (`Cisco AP Location`, and the `<Role> Cisco Controller Name` and `... IP Address` lines), are written from expectations. A separate check of them is in progress; no result is claimed here. They have run only against the simulated controller.
- **The cutover tag checks are unconfirmed on a controller.** The policy tag labels (`Policy Tag Name`, `Number of WLAN-POLICY maps`) and the output of `show wireless tag policy|site detailed <name>` for a tag that does not exist were not confirmed. The site label `Site Tag Name` comes from Cisco documentation only. Tests use made-up output.
- **CI does not run these tests.** Only `cisco_ios/cat9300/tests` is wired in.
- What the AP does with a rename or a static IP in terms of rejoin timing, and whether a controller-side change survives without `write memory`, were not observed.

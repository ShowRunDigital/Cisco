# ============================================================
# CISCO NETWORK AUTOMATION - COMMAND COLLECTION
# ============================================================
# Purpose:
#   1. Read a list of Cisco switches from a CSV file.
#   2. Read a list of commands from a TXT file.
#   3. Connect to each switch using SSH via Netmiko.
#   4. Execute the commands on each switch.
#   5. Save the results to individual text files.
#
# Usage:
#   python upgrade_preflight.py
#   python upgrade_preflight.py --dry-run
#
#   --dry-run checks devices.csv and commands.txt and lists
#   what would run. It connects to nothing, writes nothing
#   and asks for no password.
#
# Safety:
#   - Only "show" commands are accepted.
#   - A rejected login stops the run, so the same password
#     is not tried on the other switches.
#   - Exits non-zero unless every switch was collected.
#
# Requirements:
#   - Python 3
#   - Netmiko
#   - devices.csv
#   - commands.txt
#
# All collected files are saved under:
#   C:\NetworkAutomation\outputs\
# ============================================================

# ------------------------------------------------------------
# SECTION 1: IMPORT REQUIRED LIBRARIES
# ------------------------------------------------------------

# Reads command-line options, such as --dry-run.
import argparse

# Reads CSV files, such as our switch inventory.
import csv

# Allows password entry without displaying it on screen.
import getpass

# Renames a finished output file into place.
import os

# Stops the script with an exit code.
import sys

# Waits for a new timestamp when a run folder is taken.
import time

# Provides tools for working with Windows file paths.
from pathlib import Path

# Generates timestamps for organizing collection results.
from datetime import datetime

# Netmiko handles SSH connections to network devices.
# NetmikoAuthenticationException means a rejected login.
from netmiko import ConnectHandler, NetmikoAuthenticationException

# ------------------------------------------------------------
# SECTION 2: READ COMMAND-LINE OPTIONS
# ------------------------------------------------------------

parser = argparse.ArgumentParser(
    description="Collect show command output from Cisco switches."
)
parser.add_argument(
    "--dry-run",
    action="store_true",
    help="check the input files and list what would run; "
    "connect to nothing and write nothing",
)
args = parser.parse_args()

# ------------------------------------------------------------
# SECTION 3: DEFINE FILE PATHS
# ------------------------------------------------------------

# Get the directory where this Python script is located.
# Example: C:\NetworkAutomation
BASE = Path(__file__).resolve().parent

# ------------------------------------------------------------
# SECTION 4: LOAD AND CHECK THE SWITCH INVENTORY
# ------------------------------------------------------------

# Open the CSV file containing our switch information.
# Expected columns:
#   hostname,ip,device_type
#
# Example:
#   SW-HQ-01,10.10.10.11,cisco_ios
#   SW-HQ-02,10.10.10.12,cisco_ios

REQUIRED_COLUMNS = ["hostname", "ip", "device_type"]

# The hostname becomes a file name. These characters change
# the path or are not allowed in a Windows file name.
BAD_NAME_CHARACTERS = '/\\:*?"<>|'

try:
    # utf-8-sig also accepts the byte order mark Excel adds.
    with open(BASE / "devices.csv", newline="", encoding="utf-8-sig") as f:

        # DictReader converts each CSV row into a dictionary.
        # Example:
        # {
        #     "hostname": "SW-HQ-01",
        #     "ip": "10.10.10.11",
        #     "device_type": "cisco_ios"
        # }
        reader = csv.DictReader(f)
        columns = reader.fieldnames or []

        # Keep the line number of each row for error messages.
        numbered_devices = [(reader.line_num, row) for row in reader]

except (OSError, UnicodeDecodeError, csv.Error) as error:
    sys.exit(f"ERROR: cannot read devices.csv: {error}")

missing = [name for name in REQUIRED_COLUMNS if name not in columns]

if missing:
    sys.exit(f"ERROR: devices.csv is missing column(s): {', '.join(missing)}")

if not numbered_devices:
    sys.exit("ERROR: devices.csv lists no devices.")

# Two names differing only in case would share one file.
seen = set()

for line, device in numbered_devices:
    where = f"ERROR: devices.csv line {line}:"

    for column in REQUIRED_COLUMNS:
        if not (device[column] or "").strip():
            sys.exit(f"{where} blank {column}.")

    name = device["hostname"]

    if (
        not name.strip().strip(".")
        or not name.isprintable()
        or any(character in BAD_NAME_CHARACTERS for character in name)
    ):
        sys.exit(f"{where} hostname {name!r} is not allowed in a file name.")

    if name.strip().casefold() in seen:
        sys.exit(f"{where} duplicate hostname {name!r}.")

    seen.add(name.strip().casefold())

devices = [device for _, device in numbered_devices]

# ------------------------------------------------------------
# SECTION 5: LOAD AND CHECK THE COMMAND LIST
# ------------------------------------------------------------

# Open commands.txt and read the commands to execute.
#
# Example contents:
#   show version
#   show inventory
#   show interfaces status | include connected

# Pipe filters that only narrow what is displayed. Any other
# word after a "|" is refused, which covers redirect, tee,
# append and vsh.
PIPE_FILTERS = {"include", "exclude", "begin", "section", "count"}


def is_read_only(command):
    """True for a "show" command that cannot change anything."""

    # No control characters, command chaining or redirection.
    if not command.isprintable() or any(c in ";&<>" for c in command):
        return False

    show, *filters = command.split("|")
    words = show.split()

    if len(words) < 2 or words[0].lower() != "show":
        return False

    return all(
        part.split() and part.split()[0].lower() in PIPE_FILTERS
        for part in filters
    )


try:
    with open(BASE / "commands.txt", encoding="utf-8-sig") as f:

        # Remove leading/trailing whitespace from each line.
        stripped = [(number, line.strip()) for number, line in enumerate(f, 1)]

except (OSError, UnicodeDecodeError) as error:
    sys.exit(f"ERROR: cannot read commands.txt: {error}")

commands = []

for number, command in stripped:

    # Ignore blank lines and lines beginning with #.
    # This allows comments inside commands.txt.
    if not command or command.startswith("#"):
        continue

    if not is_read_only(command):
        sys.exit(
            f"ERROR: commands.txt line {number}: refused {command!r}. "
            "Only show commands are allowed, with these pipe filters: "
            f"{', '.join(sorted(PIPE_FILTERS))}."
        )

    commands.append(command)

# A dry run ends here, before any prompt, folder or connection.
if args.dry_run:
    print("DRY RUN: nothing is connected to or written.")
    print(f"\nDevices ({len(devices)}):")

    for device in devices:
        print(
            f"  {device['hostname']}  {device['ip']}  "
            f"{device['device_type']}"
        )

    print(f"\nCommands ({len(commands)}):")

    for command in commands:
        print(f"  {command}")

    sys.exit(0)

# ------------------------------------------------------------
# SECTION 6: PROMPT FOR SSH CREDENTIALS
# ------------------------------------------------------------

# Request the username that will authenticate to the switches.
username = input("SSH Username: ")

# Request the SSH password securely.
# Characters are not displayed while typing.
password = getpass.getpass("SSH Password: ")

# Credentials are kept in memory for the duration of the run.
# They are NOT written to the inventory or output files.

# ------------------------------------------------------------
# SECTION 7: CREATE THE OUTPUT DIRECTORY
# ------------------------------------------------------------

# Create the outputs directory that holds every run.
# exist_ok=True prevents errors if the folder exists.
(BASE / "outputs").mkdir(parents=True, exist_ok=True)

# Create a new directory for this collection run.
# Example: C:\NetworkAutomation\outputs\20261118_083000
#
# A run folder is never shared. Otherwise a device that fails
# now would keep the file an earlier run saved for it.
while True:

    # Generate a timestamp for this execution.
    # Example: 20261118_083000
    timestamp = datetime.now().strftime("%Y%m%d_%H%M%S")
    OUTPUT = BASE / "outputs" / timestamp

    try:
        OUTPUT.mkdir()
        break

    # Another run took this second, so wait for the next one.
    except FileExistsError:
        time.sleep(1)

# ------------------------------------------------------------
# SECTION 8: LOOP THROUGH EACH NETWORK DEVICE
# ------------------------------------------------------------

# Results for the summary at the end.
succeeded = []
failed = []

# Iterate through every switch loaded from devices.csv.
for device in devices:

    # Retrieve the hostname from the CSV entry.
    hostname = device["hostname"]

    # Display which device we're currently processing.
    print(f"\nConnecting to {hostname}...")

    # try/except prevents one failed device from stopping
    # collection against the remaining switches. A rejected
    # login is the exception: see section 13.
    try:

        # ----------------------------------------------------
        # SECTION 9: ESTABLISH SSH CONNECTION
        # ----------------------------------------------------

        # ConnectHandler establishes an SSH session.
        #
        # device_type:
        #   cisco_ios  = Cisco IOS / IOS-XE
        #   cisco_nxos = Cisco Nexus NX-OS
        #
        # host:
        #   Management IP from devices.csv
        #
        # username/password:
        #   Credentials entered above.
        #
        # The "with" statement automatically disconnects
        # when the connection block finishes.

        with ConnectHandler(
            device_type=device["device_type"],
            host=device["ip"],
            username=username,
            password=password
        ) as connection:

            # ------------------------------------------------
            # SECTION 10: CREATE OUTPUT FILE FOR THIS SWITCH
            # ------------------------------------------------

            # Build a filename using the switch hostname.
            # Example:
            # C:\NetworkAutomation\outputs\
            # 20261118_083000\SW-HQ-01.txt

            output_file = OUTPUT / f"{hostname}.txt"

            # Write to a temporary name first. The report only
            # reads *.txt, so an unfinished file is never read.
            partial_file = OUTPUT / f"{hostname}.partial"

            # Open the temporary file for writing.
            #
            # "w" creates a new file or overwrites an
            # existing file with the same name.
            #
            # UTF-8 supports a wide range of characters.
            try:
                with open(partial_file, "w", encoding="utf-8") as f:

                    # --------------------------------------------
                    # SECTION 11: EXECUTE COMMANDS
                    # --------------------------------------------

                    # Loop through every command in commands.txt.
                    for command in commands:

                        # Show command progress in the console.
                        print(f"Running: {command}")

                        # Execute the command over the SSH session.
                        #
                        # send_command() automatically handles
                        # Cisco CLI prompts and reads the output.
                        #
                        # read_timeout=90 allows up to 90 seconds
                        # to finish reading a command's response.
                        result = connection.send_command(
                            command,
                            read_timeout=90
                        )

                        # ----------------------------------------
                        # SECTION 12: WRITE COMMAND OUTPUT
                        # ----------------------------------------

                        # Add separators for readability.
                        f.write(f"\n{'=' * 60}\n")

                        # Identify the command being executed.
                        f.write(f"COMMAND: {command}\n")

                        # Add another separator.
                        f.write(f"{'=' * 60}\n")

                        # Save the command output to the file.
                        f.write(result + "\n")

                # Every command succeeded, so give the file
                # its real name.
                os.replace(partial_file, output_file)

            # If anything failed, remove the unfinished file.
            finally:
                partial_file.unlink(missing_ok=True)

            # Inform the operator that the file was saved.
            print(f"Saved: {output_file}")

        succeeded.append(hostname)

    # --------------------------------------------------------
    # SECTION 13: HANDLE CONNECTION OR COMMAND ERRORS
    # --------------------------------------------------------

    # A rejected login stops the run. Trying the same password
    # on more switches could lock the account.
    except NetmikoAuthenticationException as error:
        print(f"ERROR on {hostname}: {error}")
        print("Authentication failed. Stopping to avoid an account lockout.")
        failed.append(hostname)
        break

    # If SSH or command execution fails, display the error
    # and continue to the next switch.
    except Exception as error:
        print(f"ERROR on {hostname}: {error}")
        failed.append(hostname)

# ------------------------------------------------------------
# SECTION 14: SUMMARY AND END OF EXECUTION
# ------------------------------------------------------------

# The loop goes in order, so anything not yet counted was
# never attempted.
not_attempted = [
    device["hostname"] for device in devices[len(succeeded) + len(failed):]
]

# Display a message after every device has been processed.
if not not_attempted:
    print("\nCollection complete!")
else:
    print("\nCollection stopped.")

for label, names in (
    ("Succeeded", succeeded),
    ("Failed", failed),
    ("Not attempted", not_attempted),
):
    print(f"{label} ({len(names)}): {', '.join(names) or 'none'}")

# Exit non-zero unless every switch was collected.
if failed or not_attempted:
    sys.exit(1)

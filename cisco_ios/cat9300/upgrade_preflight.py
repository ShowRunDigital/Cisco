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

# Reads CSV files, such as our switch inventory.
import csv

# Allows password entry without displaying it on screen.
import getpass

# Renames a finished output file into place.
import os

# Waits for a new timestamp when a run folder is taken.
import time

# Provides tools for working with Windows file paths.
from pathlib import Path

# Generates timestamps for organizing collection results.
from datetime import datetime

# Netmiko handles SSH connections to network devices.
from netmiko import ConnectHandler

# ------------------------------------------------------------
# SECTION 2: DEFINE FILE PATHS AND OUTPUT DIRECTORY
# ------------------------------------------------------------

# Get the directory where this Python script is located.
# Example: C:\NetworkAutomation
BASE = Path(__file__).resolve().parent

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
# SECTION 3: LOAD THE SWITCH INVENTORY
# ------------------------------------------------------------

# Open the CSV file containing our switch information.
# Expected columns:
#   hostname,ip,device_type
#
# Example:
#   SW-HQ-01,10.10.10.11,cisco_ios
#   SW-HQ-02,10.10.10.12,cisco_ios

with open(BASE / "devices.csv", newline="") as f:

    # DictReader converts each CSV row into a dictionary.
    # Example:
    # {
    #     "hostname": "SW-HQ-01",
    #     "ip": "10.10.10.11",
    #     "device_type": "cisco_ios"
    # }
    devices = list(csv.DictReader(f))

# ------------------------------------------------------------
# SECTION 4: LOAD THE COMMAND LIST
# ------------------------------------------------------------

# Open commands.txt and read the commands to execute.
#
# Example contents:
#   show version
#   show inventory
#   show interfaces status

with open(BASE / "commands.txt") as f:

    commands = [
        # Remove leading/trailing whitespace from each line.
        line.strip()

        # Read each line from the file.
        for line in f

        # Ignore blank lines and lines beginning with #.
        # This allows comments inside commands.txt.
        if line.strip() and not line.startswith("#")
    ]

# ------------------------------------------------------------
# SECTION 5: PROMPT FOR SSH CREDENTIALS
# ------------------------------------------------------------

# Request the username that will authenticate to the switches.
username = input("SSH Username: ")

# Request the SSH password securely.
# Characters are not displayed while typing.
password = getpass.getpass("SSH Password: ")

# Credentials are kept in memory for the duration of the run.
# They are NOT written to the inventory or output files.

# ------------------------------------------------------------
# SECTION 6: LOOP THROUGH EACH NETWORK DEVICE
# ------------------------------------------------------------

# Iterate through every switch loaded from devices.csv.
for device in devices:

    # Retrieve the hostname from the CSV entry.
    hostname = device["hostname"]

    # Display which device we're currently processing.
    print(f"\nConnecting to {hostname}...")

    # try/except prevents one failed device from stopping
    # collection against the remaining switches.
    try:

        # ----------------------------------------------------
        # SECTION 7: ESTABLISH SSH CONNECTION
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
            # SECTION 8: CREATE OUTPUT FILE FOR THIS SWITCH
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
                    # SECTION 9: EXECUTE COMMANDS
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
                        # SECTION 10: WRITE COMMAND OUTPUT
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

    # --------------------------------------------------------
    # SECTION 11: HANDLE CONNECTION OR COMMAND ERRORS
    # --------------------------------------------------------

    # If authentication, SSH, or command execution fails,
    # display the error and continue to the next switch.
    except Exception as error:
        print(f"ERROR on {hostname}: {error}")

# ------------------------------------------------------------
# SECTION 12: END OF EXECUTION
# ------------------------------------------------------------

# Display a message after every device has been processed.
print("\nCollection complete!")

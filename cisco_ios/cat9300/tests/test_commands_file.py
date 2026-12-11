# ============================================================
# Tests for the shipped commands.txt
#
# Pins which commands run on every switch and which are left
# commented out. The collector's dry run is given the list
# with netmiko faked, so nothing connects to a switch.
# ============================================================

import contextlib
import io
import re
import runpy
import shutil
import sys
import tempfile
import types
import unittest
from pathlib import Path
from unittest import mock

SOURCE = Path(__file__).resolve().parent.parent


def listed(block):
    return [line.strip() for line in block.strip().splitlines()]


# Run on every switch.
ACTIVE = listed("""
    show running-config
    show startup-config
    show version
    show boot
    show install summary
    show romvar
    show file systems
    show reload history
    show logging
    show logging onboard switch active uptime detail
    show inventory
    show module
    show environment all
    show switch
    show switch detail
    show switch neighbors
    show switch stack-ring speed
    show switch stack-ports summary
    show switch stack-ports detail
    show redundancy
    show clock
    show processes cpu sorted
    show processes cpu history
    show processes memory sorted
    show platform
    show platform resources
    show platform software status control-processor brief
    show ip interface brief
    show cdp neighbors
    show cdp neighbors detail
    show interfaces status
    show interfaces counters errors
    show interfaces trunk
    show vlan brief
    show spanning-tree summary totals
    show spanning-tree inconsistentports
    show etherchannel summary
    show errdisable recovery
    show mac address-table
    show ip arp
    show ip route summary
    show license summary
    show license status
    show sdm prefer
    show ntp status
    show ntp associations
    show crypto pki certificates
    show ip ssh
    show crypto entropy status
""")

# Commented out: empty or error output when the feature is not used.
OPTIONAL = listed("""
    show power inline
    show interfaces transceiver
    show interfaces status err-disabled
    show stack-power
    show stack-power detail
    show lldp neighbors detail
    show ip route
    show ip protocols
    show ip ospf neighbor
    show ip eigrp neighbors
    show ip bgp summary
    show isis neighbors
    show bfd neighbors details
    show standby brief
    show vrrp brief
    show ip igmp snooping groups
    show ip mroute
    show ip pim neighbor
    show vtp status
    show aaa servers
    show access-session
    show udld
    show ip dhcp snooping statistics
    show device-tracking database
""")

# Collected after everything else, in this order.
CONFIGS = ["show running-config", "show startup-config"]

# A "#" line whose first word is "show" is a switched-off command.
SWITCHED_OFF = re.compile(r"(?m)^[ \t]*#[ \t]*(?=show\b)")


def active_commands(text):
    return [
        line.strip()
        for line in text.splitlines()
        if line.strip() and not line.strip().startswith("#")
    ]


def optional_commands(text):
    return [
        line[match.end() :].strip()
        for line in text.splitlines()
        if (match := SWITCHED_OFF.match(line))
    ]


class CommandsFileTests(unittest.TestCase):
    def setUp(self):
        self.text = (SOURCE / "commands.txt").read_text(encoding="utf-8")

    def test_active_commands(self):
        self.assertCountEqual(active_commands(self.text), ACTIVE)

    def test_optional_commands_are_commented_out(self):
        self.assertCountEqual(optional_commands(self.text), OPTIONAL)

    # The report takes the first matching heading, so config text
    # shaped like a heading must come after the real results.
    def test_configs_are_the_last_commands(self):
        for label, text in (
            ("as shipped", self.text),
            ("every optional command on", SWITCHED_OFF.sub("", self.text)),
        ):
            with self.subTest(label):
                self.assertEqual(active_commands(text)[-2:], CONFIGS)

    def test_a_command_after_the_configs_is_noticed(self):
        changed = self.text + "\n# show tech-support\n"
        switched_on = SWITCHED_OFF.sub("", changed)

        self.assertNotEqual(active_commands(switched_on)[-2:], CONFIGS)

    def test_header_warns_about_secrets_and_privilege(self):
        header = self.text.split("\n\n")[0].lower()

        for words in ("running", "startup", "secrets", "restrict", "privilege 15"):
            self.assertIn(words, header)

        self.assertIn("enable", header)

    def test_a_switched_on_optional_command_is_noticed(self):
        changed = self.text + "\nshow power inline\n# show tech-support\n"

        self.assertNotEqual(sorted(active_commands(changed)), sorted(ACTIVE))
        self.assertIn("show tech-support", optional_commands(changed))

    def dry_run(self, text):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        base = Path(temp.name)
        shutil.copy(SOURCE / "upgrade_preflight.py", base)
        shutil.copy(SOURCE / "devices.example.csv", base / "devices.csv")
        (base / "commands.txt").write_text(text, encoding="utf-8")

        netmiko = types.ModuleType("netmiko")
        netmiko.ConnectHandler = mock.Mock(side_effect=AssertionError("connected"))
        netmiko.NetmikoAuthenticationException = Exception
        script = str(base / "upgrade_preflight.py")
        output = io.StringIO()

        with (
            mock.patch.dict(sys.modules, {"netmiko": netmiko}),
            mock.patch.object(sys, "argv", [script, "--dry-run"]),
            contextlib.redirect_stdout(output),
            self.assertRaises(SystemExit) as stop,
        ):
            runpy.run_path(script)

        return stop.exception.code, output.getvalue()

    def test_collector_accepts_every_command_switched_on(self):
        code, output = self.dry_run(SWITCHED_OFF.sub("", self.text))

        self.assertEqual(code, 0)
        self.assertIn(f"Commands ({len(ACTIVE) + len(OPTIONAL)}):", output)


if __name__ == "__main__":
    unittest.main()

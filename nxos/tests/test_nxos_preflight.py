"""Tests for nxos_preflight.py. Netmiko is faked: nothing here opens a connection."""
import contextlib
import csv
import importlib.util
import io
import signal
import sys
import tempfile
import time
import types
import unittest
from pathlib import Path
from unittest import mock

NXOS = Path(__file__).resolve().parents[1]


def unfaked_connect(**kwargs):
    raise AssertionError('a test reached ConnectHandler without a fake')


def load_module():
    fake = types.ModuleType('netmiko')
    fake.ConnectHandler = unfaked_connect
    spec = importlib.util.spec_from_file_location('nxos_preflight', NXOS / 'nxos_preflight.py')
    module = importlib.util.module_from_spec(spec)
    with mock.patch.dict(sys.modules, {'netmiko': fake}):
        spec.loader.exec_module(module)
    return module


pre = load_module()

VERSION_OUTPUT = 'Software\n  NXOS: version 10.3(4a)\n'


class NetmikoAuthenticationException(Exception):
    """Same class name as Netmiko's; the collector must not need the real library."""


class FakeNet:
    """Stands in for ConnectHandler and records every host that was offered credentials."""

    def __init__(self, outputs=None, connect_errors=None, on_connect=None):
        self.outputs = outputs or {}
        self.connect_errors = connect_errors or {}
        self.on_connect = on_connect
        self.hosts = []
        self.sent = []

    def __call__(self, **kwargs):
        host = kwargs['host']
        self.hosts.append(host)
        if self.on_connect:
            self.on_connect(host)
        if host in self.connect_errors:
            raise self.connect_errors[host]
        return FakeConnection(self, host)


class FakeConnection:
    def __init__(self, net, host):
        self.net, self.host = net, host

    def send_command(self, cmd, **kwargs):
        self.net.sent.append(cmd)
        default = VERSION_OUTPUT if cmd == 'show version' else f'output for {self.host}\n'
        return self.net.outputs.get(cmd, default)

    def disconnect(self):
        pass


class Run:
    def __init__(self, code, text, prompted, summary, folder):
        self.code, self.text, self.prompted = code, text, prompted
        self.summary, self.folder = summary, folder

    def log(self, name):
        return (self.folder / name).read_text(encoding='utf-8')


class Base(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.tmp = Path(tmp.name)

    def write(self, name, text):
        path = self.tmp / name
        path.write_text(text, encoding='utf-8')
        return path

    def run_main(self, inventory='sw1.example\n', commands='show version\n', net=None, extra=()):
        net = net or FakeNet()
        devices = self.write('devices.csv', inventory)
        command_file = self.write('commands.txt', commands)
        out = self.tmp / 'reports'
        argv = ['nxos_preflight.py', '--devices', str(devices), '--commands', str(command_file),
                '--output', str(out), *extra]
        stream = io.StringIO()
        password = mock.Mock(return_value='not-a-real-password')
        with mock.patch.object(sys, 'argv', argv), mock.patch.object(pre, 'ConnectHandler', net), \
                mock.patch('builtins.input', return_value='user'), mock.patch.object(pre, 'getpass', password), \
                contextlib.redirect_stdout(stream), contextlib.redirect_stderr(stream):
            try:
                code = pre.main()
            except SystemExit as e:
                code = e.code
            except KeyboardInterrupt:
                code = 'uncaught KeyboardInterrupt'
        folders = [p for p in out.iterdir() if p.is_dir()] if out.is_dir() else []
        folder = folders[0] if folders else None
        summary = {}
        if folder and (folder / 'summary.csv').is_file():
            with (folder / 'summary.csv').open(encoding='utf-8', newline='') as f:
                summary = {row['device']: row for row in csv.DictReader(f)}
        return Run(code, stream.getvalue(), password.called, summary, folder)


class UnrecognisedErrors(Base):
    def test_error_text_is_not_collected(self):
        errors = ['% Permission denied for the role', 'ERROR: something went wrong',
                  'Cmd exec error.', 'No such file or directory',
                  '/bootflash/x.bin: No such file or directory']
        for text in errors:
            with self.subTest(text=text):
                self.assertEqual(pre.classify('show module', text + '\n'), 'COMMAND_ERROR')

    def test_unknown_percent_message_needs_review(self):
        self.assertTrue(pre.classify('show module', '% Something unexpected\n').startswith('REVIEW'))

    def test_empty_output_is_not_collected(self):
        run = self.run_main(commands='show module\n', net=FakeNet(outputs={'show module': ' \n'}))
        self.assertEqual(run.summary['sw1.example']['status'], 'REVIEW')
        self.assertEqual(run.summary['sw1.example']['commands_ok'], '0')

    def test_permission_denied_fails_the_device(self):
        net = FakeNet(outputs={'show module': '% Permission denied for the role\n'})
        run = self.run_main(commands='show module\n', net=net)
        self.assertEqual(run.summary['sw1.example']['status'], 'FAILED')

    def test_error_words_inside_log_lines_stay_ok(self):
        output = ''.join(f'2026 Jan  1 00:00:0{i} sw %X-3-Y: ERROR: open: No such file or directory\n'
                         for i in range(8))
        self.assertEqual(pre.classify('show logging last 100', output), 'OK')


class LogNames(Base):
    def assert_separate_logs(self, hosts):
        run = self.run_main(inventory='hostname\n' + ''.join(h + '\n' for h in hosts))
        logs = sorted(run.folder.glob('*.txt'))
        self.assertEqual(len(logs), len(hosts), run.text)
        self.assertEqual(len({p.name.casefold() for p in logs}), len(hosts))
        devices = sorted(p.read_text(encoding='utf-8').splitlines()[0] for p in logs)
        self.assertEqual(devices, sorted(f'DEVICE: {h}' for h in hosts))

    def test_punctuation_collision(self):
        self.assert_separate_logs(['a/b', 'a_b'])

    def test_ipv6_collision(self):
        self.assert_separate_logs(['2001:db8::1', '2001::db8:1'])

    def test_truncation_collision(self):
        self.assert_separate_logs(['a' * 100 + '.one', 'a' * 100 + '.two'])

    def test_case_only_difference_is_refused(self):
        net = FakeNet()
        run = self.run_main(inventory='SW1\nsw1\n', net=net)
        self.assertEqual(run.code, 2, run.text)
        self.assertFalse(run.prompted)
        self.assertEqual(net.hosts, [])

    def test_existing_log_is_never_overwritten(self):
        existing = self.write('sw1.example.txt', 'earlier evidence\n')
        with mock.patch.object(pre, 'ConnectHandler', FakeNet()):
            result = pre.worker('sw1.example', 'user', 'pw', '', ['show version'], self.tmp, 5, 5)
        self.assertEqual(existing.read_text(encoding='utf-8'), 'earlier evidence\n')
        self.assertTrue(result['error'])


class CommandFilter(Base):
    def load(self, text):
        return pre.load_commands(self.write('c.txt', text + '\n'))

    def test_writing_and_chaining_forms_are_refused(self):
        bad = ['show run > bootflash:x', 'show run >> bootflash:x', 'show run | redirect bootflash:x',
               'show run | tee bootflash:x', 'show run | vsh', 'show version && reload',
               'show run | include a | tee bootflash:x', 'show run | sort -o bootflash:x',
               'show run | include "a\\" | tee bootflash:x"', 'show run "| vsh"',
               'show run | include "unbalanced', 'show run ||',
               'show run | include a" | tee bootflash:x "', 'show version ; reload', 'reload']
        for cmd in bad:
            with self.subTest(cmd=cmd), self.assertRaises(ValueError):
                self.load(cmd)

    def test_ordinary_filters_are_allowed(self):
        good = ['show run | include hostname', 'show run | exclude ^$ | begin interface',
                'show interface status | grep -i connected | count', 'show run | section ospf',
                'show interface | egrep "Eth|Po" | head lines 5', 'show logging | last 20 | no-more',
                'show version | json-pretty', 'show mac address-table | wc -l', 'show cdp neighbors | sort']
        for cmd in good:
            with self.subTest(cmd=cmd):
                self.assertEqual(self.load(cmd), [cmd])

    def test_shipped_command_file_loads(self):
        self.assertGreater(len(pre.load_commands(NXOS / 'nxos_commands.txt')), 20)


class CtrlC(Base):
    def test_interrupt_stops_new_devices_and_writes_summary(self):
        def interrupt(host):
            signal.raise_signal(signal.SIGINT)
            time.sleep(0.2)

        handler = signal.getsignal(signal.SIGINT)
        net = FakeNet(on_connect=interrupt)
        run = self.run_main(inventory='a.example\nb.example\nc.example\n', net=net, extra=['--workers', '1'])
        self.assertEqual(net.hosts, ['a.example'], run.text)
        self.assertEqual(run.code, 130, run.text)
        self.assertEqual(run.summary['a.example']['connection'], 'SUCCESS')
        for host in ('b.example', 'c.example'):
            self.assertEqual(run.summary[host]['status'], 'NOT_COLLECTED')
            self.assertEqual(run.summary[host]['connection'], 'NOT_ATTEMPTED')
        self.assertIs(signal.getsignal(signal.SIGINT), handler)


class ExitCode(Base):
    def test_failed_device_gives_exit_1(self):
        net = FakeNet(connect_errors={'b.example': TimeoutError('unreachable')})
        run = self.run_main(inventory='a.example\nb.example\n', net=net)
        self.assertEqual(run.code, 1, run.text)
        self.assertEqual(run.summary['a.example']['status'], 'COLLECTED')

    def test_success_and_review_give_exit_0(self):
        run = self.run_main(commands='show version\nshow install all impact nxos bootflash:x.bin\n')
        self.assertEqual(run.summary['sw1.example']['status'], 'REVIEW')
        self.assertIn(run.code, (0, None), run.text)


class Inventory(Base):
    def assert_refused(self, inventory, extra=()):
        net = FakeNet()
        run = self.run_main(inventory=inventory, net=net, extra=extra)
        self.assertEqual(run.code, 2, f'{inventory!r}: {run.text}')
        self.assertEqual(net.hosts, [])
        self.assertFalse(run.prompted)

    def test_blank_hostname_row(self):
        self.assert_refused('hostname,ip\nsw1.example,192.0.2.1\n,192.0.2.2\n')

    def test_short_row(self):
        self.assert_refused('site,hostname\nlab,sw1.example\nlab\n')

    def test_unknown_headers(self):
        for inventory in ('switch\nsw1.example\n', 'Switch_Name\nsw1.example\n', 'name\nsw1.example\n',
                          'Switch Name\nsw1.example\n', 'name,site\nsw1.example,lab\n'):
            with self.subTest(inventory=inventory):
                self.assert_refused(inventory)

    def test_documented_forms(self):
        forms = {
            'headerless': ('sw1.example\n192.0.2.10\n2001:db8::1\ncore-a\nswitch1\n',
                           ['sw1.example', '192.0.2.10', '2001:db8::1', 'core-a', 'switch1']),
            'headerless trailing comma': ('sw1.example,\n', ['sw1.example']),
            'hostname': ('hostname,management_ip\nsw1.example,192.0.2.10\n', ['sw1.example']),
            'host': ('host\nsw1.example\n', ['sw1.example']),
            'device': ('device\nsw1.example\n', ['sw1.example']),
            'ip': ('ip\n192.0.2.10\n', ['192.0.2.10']),
            'address': ('address\n192.0.2.10\n', ['192.0.2.10']),
        }
        for name, (inventory, hosts) in forms.items():
            with self.subTest(form=name):
                self.assertEqual(pre.load_hosts(self.write('d.csv', inventory)), hosts)

    def test_use_ip(self):
        net = FakeNet()
        self.run_main(inventory='hostname,management_ip\nsw1.example,192.0.2.10\n', net=net, extra=['--use-ip'])
        self.assertEqual(net.hosts, ['192.0.2.10'])


class Impact(Base):
    def test_placeholder_is_skipped_and_needs_review(self):
        net = FakeNet()
        commands = ('show version\nshow file bootflash:<target-image.bin> sha512sum\n'
                    'show install all impact nxos bootflash:<target-image.bin>\n')
        run = self.run_main(commands=commands, net=net)
        self.assertEqual(net.sent, ['show version'])
        row = run.summary['sw1.example']
        self.assertEqual((row['status'], row['impact'], row['needs_review']), ('REVIEW', 'NOT_RUN', '2'))
        self.assertIn('placeholder', run.text)
        self.assertIn('[SKIPPED: unedited placeholder] show install', run.log('sw1.example.txt'))

    def test_failure_text_is_an_error(self):
        cmd = 'show install all impact nxos bootflash:x.bin'
        for text in ('Pre-upgrade check failed. Return code 0x1', 'Unable to verify NXOS image',
                     'Installation has failed'):
            with self.subTest(text=text):
                net = FakeNet(outputs={cmd: f'Verifying image\nline two\nline three\n{text}\n'})
                self.setUp()
                run = self.run_main(commands=cmd + '\n', net=net)
                row = run.summary['sw1.example']
                self.assertEqual((row['status'], row['impact'], row['command_errors']),
                                 ('FAILED', 'IMPACT_FAILED', '1'))

    def test_report_keeps_the_installer_reason(self):
        cmd = 'show install all impact nxos bootflash:x.bin'
        run = self.run_main(commands=cmd + '\n', net=FakeNet(outputs={cmd: 'Pre-upgrade check failed.\n'}))
        spec = importlib.util.spec_from_file_location('nxos_report', NXOS / 'nxos_report.py')
        report = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(report)
        log = run.folder / 'sw1.example.txt'
        result, hits = report.inspect(log, run.log(log.name), run.summary['sw1.example'], None)
        self.assertEqual(result['Installer'], 'Failed')
        self.assertIn(('BLOCKER', 'sw1.example', 'Installer', 'Pre-upgrade check failed.'),
                      [h[:4] for h in hits])


class Arguments(Base):
    def assert_usage_error(self, extra):
        net = FakeNet()
        run = self.run_main(net=net, extra=extra)
        self.assertEqual(run.code, 2, f'{extra}: {run.text}')
        self.assertFalse(run.prompted)
        self.assertEqual(net.hosts, [])
        self.assertIsNone(run.folder)

    def test_numbers_must_be_positive(self):
        for option in ('--workers', '--timeout', '--impact-timeout'):
            for value in ('0', '-1'):
                with self.subTest(option=option, value=value):
                    self.assert_usage_error([option, value])

    def test_missing_files(self):
        for option in ('--devices', '--commands'):
            with self.subTest(option=option):
                self.assert_usage_error([option, str(self.tmp / 'absent')])

    def test_output_is_a_file_or_below_one(self):
        blocker = self.write('plain-file', 'x')
        for path in (blocker, blocker / 'below'):
            with self.subTest(path=path.name):
                self.assert_usage_error(['--output', str(path)])


class AuthFailure(Base):
    def test_first_failure_stops_the_run(self):
        hosts = [f'sw{i}.example' for i in range(8)]
        net = FakeNet(connect_errors={h: NetmikoAuthenticationException('rejected') for h in hosts},
                      on_connect=lambda host: time.sleep(0.05))
        run = self.run_main(inventory=''.join(h + '\n' for h in hosts), net=net, extra=['--workers', '5'])
        self.assertEqual(len(net.hosts), 1, run.text)
        self.assertEqual(run.code, 1)
        self.assertEqual(len(run.summary), 8)
        self.assertEqual(sum(r['connection'] == 'NOT_ATTEMPTED' for r in run.summary.values()), 7)

    def test_later_failure_stops_new_devices(self):
        net = FakeNet(connect_errors={'b.example': NetmikoAuthenticationException('rejected')})
        run = self.run_main(inventory='a.example\nb.example\nc.example\n', net=net, extra=['--workers', '1'])
        self.assertEqual(net.hosts, ['a.example', 'b.example'], run.text)
        self.assertEqual(run.summary['c.example']['status'], 'NOT_COLLECTED')

    def test_unreachable_device_does_not_stop_the_run(self):
        net = FakeNet(connect_errors={'a.example': TimeoutError('unreachable')})
        run = self.run_main(inventory='a.example\nb.example\nc.example\n', net=net)
        self.assertEqual(sorted(net.hosts), ['a.example', 'b.example', 'c.example'])
        self.assertEqual(run.summary['c.example']['status'], 'COLLECTED')


def load_report():
    spec = importlib.util.spec_from_file_location('nxos_report', NXOS / 'nxos_report.py')
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


class HeaderlessList(Base):
    HEADINGS = ('ip-address', 'IPAddress', 'mgmt-ip', 'MgmtIP', 'IPv4', 'management-address', 'primary-ip',
                'device_ip', 'switch_ip', 'IPv6', 'mgmt_ipv4', 'ip4', 'ip.address', 'mgmt.ip', 'ipv4.address')

    def assert_refused_with_advice(self, inventory):
        net = FakeNet()
        self.setUp()
        run = self.run_main(inventory=inventory, net=net)
        self.assertEqual(run.code, 2, f'{inventory!r}: {run.text}')
        self.assertEqual(net.hosts, [])
        self.assertFalse(run.prompted)
        self.assertIn('"hostname" header', run.text)

    def test_unsupported_headings_are_never_hosts(self):
        for heading in self.HEADINGS:
            for rows in ('192.0.2.10\n192.0.2.11\n', 'sw1.example\nsw2.example\n', ''):
                with self.subTest(heading=heading, rows=rows):
                    self.assert_refused_with_advice(f'{heading}\n{rows}')

    def test_numbered_heading_above_addresses(self):
        for heading in ('Column1', 'IP1', 'address2'):
            with self.subTest(heading=heading):
                self.assert_refused_with_advice(f'{heading}\n192.0.2.10\n')

    def test_ambiguous_first_name_is_refused(self):
        for inventory in ('core-a\n', 'core.example.com\n', 'core-a\ncore-b\n'):
            with self.subTest(inventory=inventory):
                self.assert_refused_with_advice(inventory)

    def test_plain_hosts_still_load(self):
        for hosts in (['switch1', 'switch2'], ['n9k-leaf-01'], ['nexus-core1.example.com'], ['192.0.2.10'],
                      ['2001:db8::1', 'core-a'], ['core.example.com', 'edge.example.com'], ['sw4', 'sw6']):
            with self.subTest(hosts=hosts):
                path = self.write('d.csv', ''.join(h + '\n' for h in hosts))
                self.assertEqual(pre.load_hosts(path), hosts)

    def test_extra_columns_are_refused(self):
        self.assert_refused_with_advice('sw1.example,lab\nsw2.example,lab\n')


class PrintableCommands(Base):
    def test_control_and_non_ascii_characters_are_refused(self):
        for char in ('\x7f', '\x9b', '\x1b', '\x00', '\xe9', '\u202e'):
            for cmd in (f'show version{char}x', f'show run | include a{char}b'):
                with self.subTest(cmd=ascii(cmd)):
                    self.assertFalse(pre.is_read_only(cmd))

    def test_tab_stays_allowed(self):
        self.assertTrue(pre.is_read_only('show\tversion'))

    def test_backslash_quote_is_refused(self):
        # Balanced quoting, so only the backslash-quote rule can refuse it.
        self.assertFalse(pre.is_read_only('show run | include "a\\"'))


class MoreErrorText(Base):
    def test_refusals_are_command_errors(self):
        for text in ('Command authorization failed', 'Permission denied', 'Error : operation failed',
                     'Error executing command'):
            with self.subTest(text=text):
                self.assertEqual(pre.classify('show module', text + '\n'), 'COMMAND_ERROR')

    def test_missing_file_at_line_start_of_long_output(self):
        output = 'one\ntwo\nthree\nNo such file or directory\n'
        self.assertEqual(pre.classify('show module', output), 'COMMAND_ERROR')

    def test_missing_file_inside_long_impact_output(self):
        output = 'one\ntwo\nthree\nbootflash:x.bin: No such file or directory\n'
        self.assertEqual(pre.classify('show install all impact nxos bootflash:x.bin', output), 'IMPACT_FAILED')


class MoreImpactFailures(Base):
    def test_collector_and_report_agree(self):
        report = load_report()
        cmd = 'show install all impact nxos bootflash:x.bin'
        for text in ('Install has failed. Return code 0x40930011', 'Compatibility check failed'):
            with self.subTest(text=text):
                self.setUp()
                net = FakeNet(outputs={cmd: f'Verifying image\nline two\nline three\n{text}\n'})
                run = self.run_main(commands=cmd + '\n', net=net)
                row = run.summary['sw1.example']
                self.assertEqual((row['status'], row['impact']), ('FAILED', 'IMPACT_FAILED'))
                result, hits = report.inspect(run.folder / 'sw1.example.txt', run.log('sw1.example.txt'), row, None)
                self.assertEqual(result['Installer'], 'Failed')
                self.assertIn(('BLOCKER', 'sw1.example', 'Installer', text), [h[:4] for h in hits])


class HashedLogNames(Base):
    def test_colliding_names_do_not_depend_on_inventory_order(self):
        names = pre.log_names(['a/b', 'a_b'])
        self.assertEqual(names, pre.log_names(['a_b', 'a/b']))
        for name in names.values():
            self.assertRegex(name, r'^a_b-[0-9a-f]{8}\.txt$')


class ReportReviewStatuses(Base):
    def report_for(self, commands, outputs):
        run = self.run_main(commands=commands, net=FakeNet(outputs=outputs))
        report = load_report()
        log = run.folder / 'sw1.example.txt'
        result, hits = report.inspect(log, run.log(log.name), run.summary['sw1.example'], None)
        return report.render(run.folder, [result], hits), hits

    def test_empty_and_message_results_are_listed(self):
        page, hits = self.report_for('show module\nshow environment\nshow boot\n',
                                     {'show module': '', 'show environment': '% Something unexpected\n'})
        details = [h[3] for h in hits if h[0] == 'REVIEW' and h[2] == 'Collection']
        self.assertIn('show module returned no output.', details)
        self.assertIn('show environment returned a CLI message: % Something unexpected', details)
        self.assertFalse([d for d in details if d.startswith('show boot')])
        self.assertIn('show module returned no output.', page)

    def test_message_on_a_focus_command_is_listed(self):
        _, hits = self.report_for('show fex\n', {'show fex': '% Something unexpected\n'})
        self.assertIn(('REVIEW', 'sw1.example', 'FEX',
                       'show fex returned a CLI message: % Something unexpected'), [h[:4] for h in hits])


class SerialUntilProven(Base):
    def test_unreachable_first_device_does_not_release_bad_password(self):
        hosts = [f'sw{i}.example' for i in range(8)]
        errors = {h: NetmikoAuthenticationException('rejected') for h in hosts[1:]}
        errors[hosts[0]] = TimeoutError('unreachable')
        net = FakeNet(connect_errors=errors, on_connect=lambda host: time.sleep(0.05))
        run = self.run_main(inventory=''.join(h + '\n' for h in hosts), net=net, extra=['--workers', '5'])
        self.assertEqual(len(net.hosts), 2, run.text)


if __name__ == '__main__':
    unittest.main()

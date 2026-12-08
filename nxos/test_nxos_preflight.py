"""Offline tests. No Netmiko installation or switch access is needed."""
import csv
import importlib.util
import io
from contextlib import redirect_stdout
from pathlib import Path
import sys
from tempfile import TemporaryDirectory
from types import SimpleNamespace
import unittest
from unittest.mock import Mock, patch

spec = importlib.util.spec_from_file_location(
    'nxos_preflight', Path(__file__).with_name('nxos_preflight.py'))
preflight = importlib.util.module_from_spec(spec)
with patch.dict(sys.modules, {'netmiko': SimpleNamespace(ConnectHandler=Mock())}):
    spec.loader.exec_module(preflight)

IMPACT = 'show install all impact nxos bootflash:nxos.bin'


class PreflightTests(unittest.TestCase):
    def collect(self, directory, responses, commands, known_hosts=None):
        connection = Mock()
        connection.send_command.side_effect = responses
        with patch.object(preflight, 'ConnectHandler', return_value=connection) as connect:
            result = preflight.worker(
                'switch1', 'user', 'unused', '', commands, directory, 60, 600,
                known_hosts)
        connection.disconnect.assert_called_once()
        return result, connect.call_args.kwargs

    def test_disruptive_impact_needs_review_and_strict_ssh(self):
        with TemporaryDirectory() as tmp:
            result, ssh = self.collect(
                Path(tmp), ['Upgrade is disruptive'], [IMPACT])
        self.assertEqual(result['impact'], 'REVIEW_OUTPUT')
        self.assertEqual(preflight.device_status(result), 'REVIEW')
        self.assertTrue(ssh['ssh_strict'])
        self.assertTrue(ssh['system_host_keys'])

    def test_invalid_empty_or_timed_out_impact_is_failed(self):
        for response in ('% Invalid command', '', TimeoutError('timeout')):
            with self.subTest(response=response), TemporaryDirectory() as tmp:
                result, _ = self.collect(Path(tmp), [response], [IMPACT])
                self.assertEqual(result['impact'], 'COMMAND_FAILED')
                self.assertEqual(preflight.device_status(result), 'FAILED')

    def test_version_without_impact_can_be_required_for_review(self):
        with TemporaryDirectory() as tmp:
            known_hosts = Path(tmp) / 'switch_keys'
            result, ssh = self.collect(Path(tmp), ['NXOS: version 10.3(6)'],
                                       ['show  version'], known_hosts)
        self.assertEqual(result['version'], '10.3(6)')
        self.assertEqual(preflight.device_status(result), 'COLLECTED')
        self.assertEqual(preflight.device_status(result, require_impact=True), 'REVIEW')
        self.assertTrue(ssh['alt_host_keys'])
        self.assertEqual(ssh['alt_key_file'], str(known_hosts))

    def test_unrecognized_version_needs_review(self):
        with TemporaryDirectory() as tmp:
            result, _ = self.collect(Path(tmp), ['unexpected'], ['show version'])
        self.assertEqual(preflight.device_status(result), 'REVIEW')

    def test_log_write_failure_preserves_partial_data(self):
        original_open = Path.open

        def open_log(file, mode='r', *args, **kwargs):
            if mode != 'w':
                return original_open(file, mode, *args, **kwargs)
            with original_open(file, mode, *args, **kwargs) as log:
                log.write('partial output\n')
            raise OSError('simulated write failure')

        with TemporaryDirectory() as tmp, patch.object(Path, 'open', open_log):
            result, _ = self.collect(Path(tmp), [], [])
            self.assertIn('partial output', (Path(tmp) / 'switch1.txt').read_text())
        self.assertEqual(result['connection'], 'SUCCESS')
        self.assertEqual(preflight.device_status(result), 'FAILED')
        self.assertIn('simulated write failure', result['error'])

    def test_unexpected_worker_exception_does_not_lose_other_csv_rows(self):
        def worker(host, *_):
            if host == 'broken':
                raise RuntimeError('unexpected worker error')
            return dict(preflight.new_result(host), connection='SUCCESS', needs_review=1)

        with TemporaryDirectory() as tmp:
            out = Path(tmp)
            args = ['nxos_preflight.py', '--output', str(out)]
            with patch.object(sys, 'argv', args), \
                 patch.object(preflight, 'load_hosts', return_value=['broken', 'review']), \
                 patch.object(preflight, 'load_commands', return_value=[IMPACT]), \
                 patch.object(preflight, 'worker', side_effect=worker), \
                 patch.object(preflight, 'getpass', return_value='unused'), \
                 patch('builtins.input', return_value='user'), \
                 redirect_stdout(io.StringIO()) as stdout:
                preflight.main()
            with next(out.glob('*/summary.csv')).open(newline='') as file:
                statuses = {row['device']: row['status'] for row in csv.DictReader(file)}
        self.assertEqual(statuses, {'broken': 'FAILED', 'review': 'REVIEW'})
        self.assertIn('FAILED', stdout.getvalue())
        self.assertIn('REVIEW', stdout.getvalue())


if __name__ == '__main__':
    unittest.main()

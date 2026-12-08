#!/usr/bin/env python3
"""Read-only Nexus NX-OS preflight collector for NX-OS upgrades.

Inputs: devices_nxos.csv (header: hostname/ip/device/host/address, or one host per line)
        nxos_commands.txt (one SHOW command per line; # comments permitted)
Output: timestamped folder of per-device logs and summary.csv

Requires: pip install netmiko
Use a read-only account and verify switch host keys before adding them to known_hosts.
Use --known-hosts for a separate trusted host-key file.
"""
import argparse
import csv
from concurrent.futures import ThreadPoolExecutor, as_completed
from datetime import datetime
from getpass import getpass
from pathlib import Path
import re
import sys
import threading
import time

try:
    from netmiko import ConnectHandler
except ImportError:
    sys.exit("Netmiko is missing. Install with: python -m pip install netmiko")

PRINT_LOCK = threading.Lock()
BAD_CLI = re.compile(r"(?im)^\s*(?:%\s*(?:invalid|incomplete|ambiguous|error)|invalid command|syntax error|command not found)")
VERSION = re.compile(r"(?im)(?:NXOS:\s*version|NX-OS\s+version|system:\s+version)\s*([^\r\n]+)")

def load_hosts(path):
    with path.open(newline='', encoding='utf-8-sig') as f:
        records = [row for row in csv.reader(f) if row and any(x.strip() for x in row) and not row[0].lstrip().startswith('#')]
    if not records:
        raise ValueError(f"No devices in {path}")
    first = [c.strip().lower() for c in records[0]]
    acceptable = {'hostname', 'host', 'ip', 'ip_address', 'device', 'address', 'management_ip', 'mgmt_ip'}
    idx = next((i for i, c in enumerate(first) if c in acceptable), None)
    raw = (r[idx].strip() for r in records[1:] if len(r) > idx) if idx is not None else (r[0].strip() for r in records)
    return list(dict.fromkeys(h for h in raw if h))

def load_commands(path):
    commands = []
    for line in path.read_text(encoding='utf-8-sig').splitlines():
        cmd = line.strip()
        if not cmd or cmd.startswith('#'):
            continue
        # Explicitly keep this collector read-only. Semicolons and newlines are rejected.
        if not re.match(r'^show\s+', cmd, flags=re.I) or ';' in cmd or '\\n' in cmd:
            raise ValueError(f"Only read-only 'show ...' commands are allowed: {cmd}")
        commands.append(cmd)
    if not commands:
        raise ValueError(f"No show commands found in {path}")
    return commands

def safe_name(name):
    return re.sub(r'[^A-Za-z0-9_.-]+', '_', name)[:100]

def is_impact(cmd):
    return cmd.lower().split()[:4] == ['show', 'install', 'all', 'impact']


def classify(cmd, output):
    if BAD_CLI.search(output) or (is_impact(cmd) and not output.strip()):
        return 'COMMAND_ERROR'
    if is_impact(cmd):
        # A returned impact report is not an ISSU pass.
        return 'REVIEW_IMPACT'
    if cmd.lower().split() == ['show', 'version'] and not VERSION.search(output):
        return 'REVIEW_VERSION'
    return 'OK'


def new_result(host):
    return {'device': host, 'connection': 'FAILED', 'status': 'FAILED', 'version': '',
            'commands_ok': 0, 'command_errors': 0, 'needs_review': 0,
            'impact': 'NOT_RUN', 'seconds': 0, 'error': ''}


def device_status(result, require_impact=False):
    if result['connection'] != 'SUCCESS' or result['command_errors'] or result['error']:
        return 'FAILED'
    if result['needs_review'] or (require_impact and result['impact'] == 'NOT_RUN'):
        return 'REVIEW'
    return 'COLLECTED'


def worker(host, username, password, secret, commands, output_dir, timeout, impact_timeout,
           known_hosts=None):
    filename = output_dir / f'{safe_name(host)}.txt'
    result = new_result(host)
    started = time.monotonic()
    conn = None
    try:
        conn = ConnectHandler(device_type='cisco_nxos', host=host, username=username,
                              password=password, secret=secret or '', timeout=timeout,
                              conn_timeout=timeout, auth_timeout=timeout, banner_timeout=timeout,
                              fast_cli=False, ssh_strict=True,
                              system_host_keys=known_hosts is None,
                              alt_host_keys=known_hosts is not None,
                              alt_key_file=str(known_hosts) if known_hosts else '')
        result['connection'] = 'SUCCESS'
        with filename.open('w', encoding='utf-8') as log:
            log.write(f'DEVICE: {host}\nCOLLECTED: {datetime.now().isoformat(timespec="seconds")}\n')
            for index, cmd in enumerate(commands, start=1):
                log.write(f'\n{"="*80}\n[{index}/{len(commands)}] {cmd}\n{"="*80}\n')
                impact = is_impact(cmd)
                try:
                    output = conn.send_command(
                        cmd, read_timeout=impact_timeout if impact else timeout,
                        strip_prompt=True, strip_command=True)
                except Exception as e:
                    result['command_errors'] += 1
                    if impact:
                        result['impact'] = 'COMMAND_FAILED'
                    log.write(f'[COMMAND FAILED: {type(e).__name__}: {e}]\n')
                    continue

                log.write(output + '\n')
                status = classify(cmd, output)
                if cmd.lower().split() == ['show', 'version'] and status == 'OK':
                    result['version'] = VERSION.search(output).group(1).strip()
                if impact:
                    if status == 'COMMAND_ERROR':
                        result['impact'] = 'COMMAND_FAILED'
                    elif result['impact'] != 'COMMAND_FAILED':
                        result['impact'] = 'REVIEW_OUTPUT'
                if status == 'COMMAND_ERROR':
                    result['command_errors'] += 1
                elif status.startswith('REVIEW_'):
                    result['needs_review'] += 1
                else:
                    result['commands_ok'] += 1
                log.write(f'\n[COLLECTOR STATUS: {status}]\n')
    except Exception as e:
        result['error'] = f'{type(e).__name__}: {e}'
        phase = 'CONNECTION' if conn is None else 'COLLECTION'
        try:
            with filename.open('a', encoding='utf-8') as log:
                log.write(f'\n{phase} FAILED for {host}: {result["error"]}\n')
        except OSError:
            # The CSV carries the failure if this device's log can't be written.
            pass
    finally:
        if conn:
            try:
                conn.disconnect()
            except Exception:
                pass
        result['seconds'] = round(time.monotonic() - started, 1)
    return result

def main():
    parser = argparse.ArgumentParser(description='Read-only parallel Cisco Nexus preflight collector')
    parser.add_argument('--devices', default='devices_nxos.csv')
    parser.add_argument('--commands', default='nxos_commands.txt')
    parser.add_argument('--output', default='nxos_reports')
    parser.add_argument('--workers', type=int, default=5)
    parser.add_argument('--timeout', type=int, default=60, help='Normal command timeout in seconds')
    parser.add_argument('--impact-timeout', type=int, default=600, help='Long-running impact check timeout')
    parser.add_argument('--known-hosts', type=Path,
                        help='Use this trusted host-key file instead of ~/.ssh/known_hosts')
    parser.add_argument('--require-impact', action='store_true',
                        help='Mark hosts without an impact report as REVIEW')
    args = parser.parse_args()
    if args.known_hosts is not None:
        args.known_hosts = args.known_hosts.expanduser()
        if not args.known_hosts.is_file():
            parser.error(f'Known-hosts file not found: {args.known_hosts}')
    hosts = load_hosts(Path(args.devices))
    commands = load_commands(Path(args.commands))
    username = input('NX-OS SSH username: ').strip()
    password = getpass('NX-OS SSH password: ')
    secret = ''  # Enable secret usually not needed for Nexus show commands.
    if not username or not password:
        sys.exit('Username and password are required.')
    output_dir = Path(args.output) / datetime.now().strftime('%Y%m%d_%H%M%S')
    output_dir.mkdir(parents=True, exist_ok=False)
    print(f'\nStarting {len(hosts)} devices; {len(commands)} commands; {min(args.workers,len(hosts))} concurrent sessions')
    print(f'Output: {output_dir.resolve()}\n', flush=True)
    results = []
    with ThreadPoolExecutor(max_workers=max(1, args.workers)) as pool:
        futures = {pool.submit(worker, host, username, password, secret, commands,
                               output_dir, args.timeout, args.impact_timeout, args.known_hosts):host
                   for host in hosts}
        for completed, future in enumerate(as_completed(futures), 1):
            try:
                r = future.result()
            except Exception as e:
                r = new_result(futures[future])
                r['error'] = f'Worker failed: {type(e).__name__}: {e}'
            status = r['status'] = device_status(r, args.require_impact)
            results.append(r)
            with PRINT_LOCK:
                print(f'[{completed}/{len(hosts)}] {r["device"]:<25} {status:<7} '
                      f'commands={r["commands_ok"]} errors={r["command_errors"]} '
                      f'review={r["needs_review"]} {r["seconds"]}s', flush=True)
    summary = output_dir / 'summary.csv'
    columns = ['device','connection','status','version','commands_ok','command_errors',
               'needs_review','impact','seconds','error']
    with summary.open('w', newline='', encoding='utf-8') as f:
        writer = csv.DictWriter(f, fieldnames=columns)
        writer.writeheader()
        writer.writerows(sorted(results, key=lambda x:x['device']))
    print(f'\nCompleted: {sum(r["connection"] == "SUCCESS" for r in results)}/{len(results)} connected')
    print(f'Summary: {summary.resolve()}')
    print('NOTE: REVIEW_OUTPUT is expected for impact checks; inspect them manually for ISSU/EPLD/BIOS and traffic disruption.')

if __name__ == '__main__':
    main()

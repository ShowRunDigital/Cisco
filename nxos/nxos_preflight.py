#!/usr/bin/env python3
"""Read-only Nexus NX-OS preflight collector for NX-OS upgrades.

Inputs: devices_nxos.csv (header: hostname/ip/device/host/address, or one host per line)
        Add a management_ip column and use --use-ip to bypass hostname DNS.
        Example row under hostname,management_ip: nexus-core1.example.com,192.0.2.10
        Optional fex column: yes/no per switch. no skips FEX-only commands.
        Without a fex column, all commands run as before.
        nxos_commands.txt (one SHOW command per line; # comments permitted)
Output: timestamped folder of per-device logs and summary.csv

Requires: pip install netmiko
Use a read-only account on a trusted management network.
This collector uses Netmiko defaults and does not verify SSH host keys.
"""
import argparse
import csv
from concurrent.futures import ThreadPoolExecutor, as_completed
from datetime import datetime
from getpass import getpass
from ipaddress import ip_address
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

HOST_COLUMNS = {'hostname', 'host', 'device'}
IP_COLUMNS = {'management_ip', 'mgmt_ip', 'ip', 'ip_address', 'address'}


def read_device_rows(path):
    with path.open(newline='', encoding='utf-8-sig') as f:
        records = [row for row in csv.reader(f) if row and any(x.strip() for x in row) and not row[0].lstrip().startswith('#')]
    if not records:
        raise ValueError(f"No devices in {path}")
    return records


def find_column(header, names):
    return next((i for i, name in enumerate(header) if name in names), None)


def load_hosts(path):
    records = read_device_rows(path)
    first = [c.strip().lower() for c in records[0]]
    idx = find_column(first, HOST_COLUMNS)
    if idx is None:
        idx = find_column(first, IP_COLUMNS)
    raw = (r[idx].strip() for r in records[1:] if len(r) > idx) if idx is not None else (r[0].strip() for r in records)
    return list(dict.fromkeys(h for h in raw if h))


def load_ip_targets(path):
    """Return (report label, literal SSH address) pairs; never fall back to DNS."""
    records = read_device_rows(path)
    header = [cell.strip().lower() for cell in records[0]]
    host_idx = find_column(header, HOST_COLUMNS)
    ip_idx = find_column(header, IP_COLUMNS)
    if ip_idx is None:
        if all(len(row) == 1 for row in records) and host_idx is None:
            # Headerless single-column IP lists also work.
            ip_idx = 0
        else:
            raise ValueError(f"--use-ip requires a management_ip column in {path}")
    else:
        records = records[1:]
    if not records:
        raise ValueError(f"No devices in {path}")
    targets = {}
    for index, row in enumerate(records, start=1):
        address = row[ip_idx].strip() if ip_idx < len(row) else ''
        label = row[host_idx].strip() if host_idx is not None and host_idx < len(row) else ''
        try:
            address = str(ip_address(address))
        except ValueError:
            raise ValueError(f"--use-ip requires a valid management IP for {label or f'device #{index}'} in {path}") from None
        label = label or address
        if label in targets and targets[label] != address:
            raise ValueError(f"Conflicting management IPs for {label} in {path}")
        targets[label] = address
    return list(targets.items())

def load_fex_settings(path, use_ip=False):
    """Read optional FEX capability per inventory label."""
    records = read_device_rows(path)
    header = [cell.strip().lower() for cell in records[0]]
    fex_idx = find_column(header, {'fex'})
    if fex_idx is None:
        return {}
    host_idx = find_column(header, HOST_COLUMNS)
    ip_idx = find_column(header, IP_COLUMNS)
    if host_idx is None and ip_idx is None:
        raise ValueError(f"fex column in {path} requires a hostname or IP column")
    settings = {}
    for index, row in enumerate(records[1:], start=1):
        label = row[host_idx].strip() if host_idx is not None and host_idx < len(row) else ''
        if not label and ip_idx is not None and ip_idx < len(row) and (use_ip or host_idx is None):
            address = row[ip_idx].strip()
            label = str(ip_address(address)) if use_ip else address
        if not label:
            raise ValueError(f"No device label for inventory entry #{index} in {path}")
        value = row[fex_idx].strip().lower() if fex_idx < len(row) else ''
        if value not in {'yes', 'no'}:
            raise ValueError(f"Set fex to yes or no for {label} in {path}")
        enabled = value == 'yes'
        if label in settings and settings[label] != enabled:
            raise ValueError(f"Conflicting fex values for {label} in {path}")
        settings[label] = enabled
    return settings


def is_fex_command(cmd):
    tokens = cmd.partition('|')[0].lower().split()
    return (tokens[:2] == ['show', 'fex']
            or (tokens[:2] == ['show', 'interface']
                and any(token in {'fex-fabric', 'fex-intf'} for token in tokens[2:])))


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
           connect_address=None, fex_enabled=True):
    filename = output_dir / f'{safe_name(host)}.txt'
    result = new_result(host)
    started = time.monotonic()
    conn = None
    try:
        conn = ConnectHandler(device_type='cisco_nxos', host=connect_address or host, username=username,
                              password=password, secret=secret or '', timeout=timeout,
                              conn_timeout=timeout, auth_timeout=timeout, banner_timeout=timeout,
                              fast_cli=False)
        result['connection'] = 'SUCCESS'
        with filename.open('w', encoding='utf-8') as log:
            log.write(f'DEVICE: {host}\nCOLLECTED: {datetime.now().isoformat(timespec="seconds")}\n')
            selected = []
            for cmd in commands:
                if not fex_enabled and is_fex_command(cmd):
                    log.write(f'[SKIPPED: inventory fex=no] {cmd}\n')
                else:
                    selected.append(cmd)
            for index, cmd in enumerate(selected, start=1):
                log.write(f'\n{"="*80}\n[{index}/{len(selected)}] {cmd}\n{"="*80}\n')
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
    parser.add_argument('--use-ip', action='store_true',
                        help='Connect to the literal management IP in the inventory instead of the hostname')
    parser.add_argument('--commands', default='nxos_commands.txt')
    parser.add_argument('--output', default='nxos_reports')
    parser.add_argument('--workers', type=int, default=5)
    parser.add_argument('--timeout', type=int, default=60, help='Normal command timeout in seconds')
    parser.add_argument('--impact-timeout', type=int, default=600, help='Long-running impact check timeout')
    parser.add_argument('--require-impact', action='store_true',
                        help='Mark hosts without an impact report as REVIEW')
    args = parser.parse_args()
    devices = Path(args.devices)
    try:
        targets = load_ip_targets(devices) if args.use_ip else [(host, None) for host in load_hosts(devices)]
        fex_settings = load_fex_settings(devices, args.use_ip)
        if not targets:
            raise ValueError(f"No devices in {devices}")
    except (OSError, ValueError) as e:
        parser.error(str(e))
    commands = load_commands(Path(args.commands))
    username = input('NX-OS SSH username: ').strip()
    password = getpass('NX-OS SSH password: ')
    secret = ''  # Enable secret usually not needed for Nexus show commands.
    if not username or not password:
        sys.exit('Username and password are required.')
    output_dir = Path(args.output) / datetime.now().strftime('%Y%m%d_%H%M%S')
    output_dir.mkdir(parents=True, exist_ok=False)
    print(f'\nStarting {len(targets)} devices; {len(commands)} commands; {min(args.workers,len(targets))} concurrent sessions')
    print(f'Output: {output_dir.resolve()}\n', flush=True)
    results = []
    with ThreadPoolExecutor(max_workers=max(1, args.workers)) as pool:
        futures = {pool.submit(worker, host, username, password, secret, commands,
                               output_dir, args.timeout, args.impact_timeout, address,
                               fex_settings.get(host, True)): host
                   for host, address in targets}
        for completed, future in enumerate(as_completed(futures), 1):
            try:
                r = future.result()
            except Exception as e:
                r = new_result(futures[future])
                r['error'] = f'Worker failed: {type(e).__name__}: {e}'
            status = r['status'] = device_status(r, args.require_impact)
            results.append(r)
            with PRINT_LOCK:
                print(f'[{completed}/{len(targets)}] {r["device"]:<25} {status:<7} '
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

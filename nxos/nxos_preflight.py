#!/usr/bin/env python3
"""Read-only Nexus NX-OS preflight collector for NX-OS upgrades.

Inputs: devices_nxos.csv (header: hostname/ip/device/host/address, or one host per line)
        Without a header, the first line must be an IP address, a name with a number in it
        (no underscore; IPv4/IPv6 do not count) or a name sharing its domain with another line;
        otherwise add a "hostname" header.
        Add a management_ip column and use --use-ip to bypass hostname DNS.
        Example row under hostname,management_ip: nexus-core1.example.com,192.0.2.10
        Optional fex column: yes/no per switch. no skips FEX-only commands.
        Without a fex column, all commands run as before.
        nxos_commands.txt (one SHOW command per line; # comments permitted)
        Commands are printable ASCII (tab allowed).
        Pipes are limited to read-only filters, spelled in full (see PIPE_FILTERS).
        A command that still holds a <placeholder> is skipped and the device is REVIEW.
Output: timestamped folder of per-device logs and summary.csv
Exit:   0 every device COLLECTED or REVIEW; 1 any device FAILED or NOT_COLLECTED;
        2 bad arguments or input files; 130 interrupted with Ctrl-C.

Ctrl-C starts no further devices; sessions already open finish, then summary.csv is written.
An authentication failure also stops further devices. Until one login has succeeded,
devices are tried one at a time so a mistyped password is offered only once.

Requires: pip install netmiko
Use a read-only account on a trusted management network.
This collector uses Netmiko defaults and does not verify SSH host keys.
"""
import argparse
import contextlib
import csv
import os
import re
import signal
import sys
import threading
import time
from collections import Counter, deque
from concurrent.futures import FIRST_COMPLETED, ThreadPoolExecutor, wait
from datetime import datetime
from getpass import getpass
from hashlib import sha256
from ipaddress import ip_address
from pathlib import Path

try:
    from netmiko import ConnectHandler
except ImportError:
    sys.exit("Netmiko is missing. Install with: python -m pip install netmiko")

BAD_CLI = re.compile(r"(?im)^\s*(?:%\s*(?:invalid|incomplete|ambiguous|error|permission denied)"
                     r"|invalid command|syntax error|command not found|error\s*:|error executing command|cmd exec error"
                     r"|command authorization failed|permission denied|no such file or directory)")
MISSING_FILE = re.compile(r"(?i)no such file or directory")
CLI_MESSAGE = re.compile(r"(?m)^\s*%")
# Same failure wording that nxos_report.py treats as a blocker.
IMPACT_FAILURE = re.compile(r"(?i)pre[- ]upgrade check failed|unable to verify nxos image|no such file or directory"
                            r"|install(?:ation)? (?:has )?failed|compatibility check (?:has )?failed"
                            r"|(?:not|in)compatible with (?:the )?(?:target|image)")
# A quoted filter argument: only quotes that wrap a whole word or phrase count.
QUOTED = re.compile(r'(?<![^\s|])"[^"]*"(?![^\s|])')
PLACEHOLDER = re.compile(r"<[A-Za-z][A-Za-z0-9_.-]*>")
PIPE_FILTERS = {'begin', 'count', 'egrep', 'exclude', 'grep', 'head', 'include', 'json', 'json-pretty',
                'last', 'no-more', 'section', 'sort', 'uniq', 'wc', 'xml'}
# These can name an output file in their Unix forms, so only plain flags are accepted.
FLAGS_ONLY_FILTERS = {'sort', 'uniq', 'wc'}
VERSION = re.compile(r"(?im)(?:NXOS:\s*version|NX-OS\s+version|system:\s+version)\s*([^\r\n]+)")

HOST_COLUMNS = {'hostname', 'host', 'device'}
IP_COLUMNS = {'management_ip', 'mgmt_ip', 'ip', 'ip_address', 'address'}
HOST_SYNTAX = re.compile(r"[A-Za-z0-9_](?:[A-Za-z0-9_.-]*[A-Za-z0-9_.])?")
# The digit in IPv4, ip6 or v4 does not make a column heading look like a device name.
IP_VERSION = re.compile(r"(?i)(?:ipv?|(?<![a-z])v)[46](?!\d)")


def read_device_rows(path):
    with path.open(newline='', encoding='utf-8-sig') as f:
        records = [row for row in csv.reader(f) if row and any(x.strip() for x in row) and not row[0].lstrip().startswith('#')]
    if not records:
        raise ValueError(f"No devices in {path}")
    return records


def find_column(header, names):
    return next((i for i, name in enumerate(header) if name in names), None)


def is_ip(value):
    try:
        ip_address(value)
        return True
    except ValueError:
        return False


def is_host(value):
    return is_ip(value) or bool(HOST_SYNTAX.fullmatch(value))


def is_plainly_host(value, others):
    """True only if the first line of a headerless list cannot be a column heading."""
    if is_ip(value):
        return True
    if not is_host(value) or '_' in value:
        return False
    # A lone word above a column of addresses is a heading, even with a number (Column1).
    if '.' not in value and others and all(map(is_ip, others)):
        return False
    if re.search(r'\d', IP_VERSION.sub('', value)):
        return True
    domain = value.lower().partition('.')[2]
    return bool(domain) and any(o.lower() != value.lower() and o.lower().partition('.')[2] == domain
                                for o in others)


def load_hosts(path):
    records = read_device_rows(path)
    first = [c.strip().lower() for c in records[0]]
    idx = find_column(first, HOST_COLUMNS)
    if idx is None:
        idx = find_column(first, IP_COLUMNS)
    if idx is None:
        # Headerless form: one host per line.
        advice = 'add a "hostname" header line above the device list'
        if any(c for r in records for c in map(str.strip, r[1:])):
            raise ValueError(f"Unrecognised header or extra columns in {path}: {advice}")
        hosts = [r[0].strip() for r in records]
        if not is_plainly_host(hosts[0], hosts[1:]):
            raise ValueError(f"Cannot tell whether {hosts[0]!r} in {path} is a device or a column heading: {advice}")
        for index, host in enumerate(hosts, start=1):
            if not is_host(host):
                raise ValueError(f"Entry #{index} in {path} is not a hostname or IP address: {host!r}")
    else:
        hosts = [r[idx].strip() if idx < len(r) else '' for r in records[1:]]
        for index, host in enumerate(hosts, start=1):
            if not host:
                raise ValueError(f"Blank {first[idx]} for inventory entry #{index} in {path}")
    return list(dict.fromkeys(hosts))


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


def is_read_only(cmd):
    text = PLACEHOLDER.sub('placeholder', cmd)
    if (not re.match(r'show\s', text, flags=re.IGNORECASE) or any(c in ';&<>`' or not (' ' <= c <= '~' or c == '\t') for c in text)
            or any(token in text for token in ('$(', '\\n', '\\"'))):
        return False
    if '"' in text.partition('|')[0]:
        return False
    text = QUOTED.sub('pattern', text)
    if '"' in text:
        return False
    parts = text.split('|')
    for part in parts[1:]:
        words = part.lower().split()
        if not words or words[0] not in PIPE_FILTERS:
            return False
        if words[0] in FLAGS_ONLY_FILTERS and not all(re.fullmatch(r'-[a-np-z]+', w) for w in words[1:]):
            return False
    return True


def load_commands(path):
    commands = []
    for line in path.read_text(encoding='utf-8-sig').splitlines():
        cmd = line.strip()
        if not cmd or cmd.startswith('#'):
            continue
        # Explicitly keep this collector read-only: no redirection, chaining or writing filters.
        if not is_read_only(cmd):
            raise ValueError("Only read-only, printable ASCII 'show ...' commands with ordinary pipe filters "
                             f"({', '.join(sorted(PIPE_FILTERS))}) are allowed: {cmd!a}")
        commands.append(cmd)
    if not commands:
        raise ValueError(f"No show commands found in {path}")
    return commands


def safe_name(name):
    return re.sub(r'[^A-Za-z0-9_.-]+', '_', name)[:100]


def log_names(labels):
    """Give every device its own log file, including on case-insensitive disks."""
    folded = {}
    for label in labels:
        other = folded.setdefault(label.casefold(), label)
        if other != label:
            raise ValueError(f"Device names differ only in letter case: {other} and {label}")
    shared = Counter(safe_name(label).casefold() for label in labels)
    names, used = {}, set()
    for label in labels:
        stem = safe_name(label)
        if shared[stem.casefold()] > 1:
            stem = f'{stem[:91]}-{sha256(label.encode()).hexdigest()[:8]}'
        candidate, number = stem, 2
        while candidate.casefold() in used:
            candidate, number = f'{stem}-{number}', number + 1
        used.add(candidate.casefold())
        names[label] = f'{candidate}.txt'
    return names


def is_impact(cmd):
    return cmd.lower().split()[:4] == ['show', 'install', 'all', 'impact']


def classify(cmd, output):
    if is_impact(cmd) and IMPACT_FAILURE.search(output):
        # Not COMMAND_ERROR: nxos_report.py then still shows the installer's own reason.
        return 'IMPACT_FAILED'
    lines = [line for line in output.splitlines() if line.strip()]
    # Longer output (logs, running-config) may merely quote the missing-file text.
    missing = MISSING_FILE.search(output) and (len(lines) <= 3 or cmd.lower().split()[:2] == ['show', 'file'])
    if BAD_CLI.search(output) or missing or (is_impact(cmd) and not lines):
        return 'COMMAND_ERROR'
    if is_impact(cmd):
        # A returned impact report is not an ISSU pass.
        return 'REVIEW_IMPACT'
    if not lines:
        return 'REVIEW_EMPTY'
    if CLI_MESSAGE.search(output):
        return 'REVIEW_MESSAGE'
    if cmd.lower().split() == ['show', 'version'] and not VERSION.search(output):
        return 'REVIEW_VERSION'
    return 'OK'


def new_result(host):
    return {'device': host, 'connection': 'FAILED', 'status': 'FAILED', 'version': '',
            'commands_ok': 0, 'command_errors': 0, 'needs_review': 0,
            'impact': 'NOT_RUN', 'seconds': 0, 'error': ''}


def device_status(result, require_impact=False):
    if result['connection'] == 'NOT_ATTEMPTED':
        return 'NOT_COLLECTED'
    if result['connection'] != 'SUCCESS' or result['command_errors'] or result['error']:
        return 'FAILED'
    if result['needs_review'] or (require_impact and result['impact'] == 'NOT_RUN'):
        return 'REVIEW'
    return 'COLLECTED'


class NotStarted(Exception):
    pass


def is_auth_failure(error):
    # Matched by name so that Netmiko's and Paramiko's classes both count.
    return any('authentication' in cls.__name__.lower() for cls in type(error).__mro__)


class Gate:
    """Decides whether another device may be offered the credentials."""

    def __init__(self):
        self.stop = threading.Event()
        self.proven = threading.Event()
        self.lock = threading.Lock()
        self.reason = ''

    def halt(self, reason):
        if not self.stop.is_set():
            self.reason = reason
            self.stop.set()

    def connect(self, host, factory):
        if not self.proven.is_set():
            with self.lock:
                if not self.proven.is_set():
                    return self._attempt(host, factory)
        return self._attempt(host, factory)

    def _attempt(self, host, factory):
        if self.stop.is_set():
            raise NotStarted(self.reason)
        try:
            conn = factory()
        except Exception as e:
            if is_auth_failure(e):
                self.halt(f'Not attempted: authentication failed on {host}')
            raise
        self.proven.set()
        return conn


def worker(host, username, password, secret, commands, output_dir, timeout, impact_timeout,
           connect_address=None, fex_enabled=True, log_name=None, gate=None):
    filename = output_dir / (log_name or f'{safe_name(host)}.txt')
    gate = gate or Gate()
    result = new_result(host)
    started = time.monotonic()
    conn = None
    created = False
    try:
        conn = gate.connect(host, lambda: ConnectHandler(device_type='cisco_nxos', host=connect_address or host, username=username,
                              password=password, secret=secret or '', timeout=timeout,
                              conn_timeout=timeout, auth_timeout=timeout, banner_timeout=timeout,
                              fast_cli=False))
        result['connection'] = 'SUCCESS'
        with filename.open('x', encoding='utf-8') as log:
            created = True
            log.write(f'DEVICE: {host}\nCOLLECTED: {datetime.now().isoformat(timespec="seconds")}\n')
            selected = []
            for cmd in commands:
                if not fex_enabled and is_fex_command(cmd):
                    log.write(f'[SKIPPED: inventory fex=no] {cmd}\n')
                elif PLACEHOLDER.search(cmd):
                    result['needs_review'] += 1
                    log.write(f'[SKIPPED: unedited placeholder] {cmd}\n')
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
                    elif status == 'IMPACT_FAILED':
                        result['impact'] = 'IMPACT_FAILED'
                    elif result['impact'] not in {'COMMAND_FAILED', 'IMPACT_FAILED'}:
                        result['impact'] = 'REVIEW_OUTPUT'
                if status in {'COMMAND_ERROR', 'IMPACT_FAILED'}:
                    result['command_errors'] += 1
                elif status.startswith('REVIEW_'):
                    result['needs_review'] += 1
                else:
                    result['commands_ok'] += 1
                log.write(f'\n[COLLECTOR STATUS: {status}]\n')
    except NotStarted as e:
        result['connection'] = 'NOT_ATTEMPTED'
        result['error'] = str(e)
    except Exception as e:
        result['error'] = f'{type(e).__name__}: {e}'
        phase = 'CONNECTION' if conn is None else 'COLLECTION'
        try:
            # Append only to a log this run created; never touch someone else's file.
            with filename.open('a' if created else 'x', encoding='utf-8') as log:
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

def positive_int(text):
    value = int(text)
    if value < 1:
        raise argparse.ArgumentTypeError('must be 1 or more')
    return value


def check_output(path):
    """Fail before the password prompt if the output folder cannot be made; create nothing."""
    existing = next(p for p in (path, *path.parents) if os.path.lexists(p))
    if not existing.is_dir() or not os.access(existing, os.W_OK | os.X_OK):
        raise ValueError(f"--output is not usable: {existing} is not a writable folder")


@contextlib.contextmanager
def stop_on_ctrl_c(gate, interrupted):
    def handler(signum, frame):
        interrupted.set()
        gate.halt('Not attempted: interrupted with Ctrl-C')
        print('\nCtrl-C: starting no more devices; waiting for open sessions, then writing summary.csv.',
              file=sys.stderr, flush=True)

    previous = signal.signal(signal.SIGINT, handler)
    try:
        yield
    finally:
        signal.signal(signal.SIGINT, previous)


def main(argv=None):
    parser = argparse.ArgumentParser(description='Read-only parallel Cisco Nexus preflight collector')
    parser.add_argument('--devices', default='devices_nxos.csv')
    parser.add_argument('--use-ip', action='store_true',
                        help='Connect to the literal management IP in the inventory instead of the hostname')
    parser.add_argument('--commands', default='nxos_commands.txt')
    parser.add_argument('--output', default='nxos_reports')
    parser.add_argument('--workers', type=positive_int, default=5)
    parser.add_argument('--timeout', type=positive_int, default=60, help='Normal command timeout in seconds')
    parser.add_argument('--impact-timeout', type=positive_int, default=600, help='Long-running impact check timeout')
    parser.add_argument('--require-impact', action='store_true',
                        help='Mark hosts without an impact report as REVIEW')
    args = parser.parse_args(argv)
    devices = Path(args.devices)
    try:
        targets = load_ip_targets(devices) if args.use_ip else [(host, None) for host in load_hosts(devices)]
        fex_settings = load_fex_settings(devices, args.use_ip)
        if not targets:
            raise ValueError(f"No devices in {devices}")
        names = log_names([host for host, _ in targets])
        commands = load_commands(Path(args.commands))
        check_output(Path(args.output))
    except (OSError, ValueError, csv.Error) as e:
        parser.error(str(e))
    for cmd in commands:
        if PLACEHOLDER.search(cmd):
            print(f'WARNING: unedited placeholder, command will be skipped (devices marked REVIEW): {cmd}',
                  file=sys.stderr)
    username = input('NX-OS SSH username: ').strip()
    password = getpass('NX-OS SSH password: ')
    secret = ''  # Enable secret usually not needed for Nexus show commands.
    if not username or not password:
        sys.exit('Username and password are required.')
    output_dir = Path(args.output) / datetime.now().strftime('%Y%m%d_%H%M%S')
    try:
        output_dir.mkdir(parents=True, exist_ok=False)
    except OSError as e:
        sys.exit(f'Cannot create output folder: {e}')
    print(f'\nStarting {len(targets)} devices; {len(commands)} commands; {min(args.workers,len(targets))} concurrent sessions')
    print(f'Output: {output_dir.resolve()}\n', flush=True)
    results = []

    def record(r):
        status = r['status'] = device_status(r, args.require_impact)
        results.append(r)
        print(f'[{len(results)}/{len(targets)}] {r["device"]:<25} {status:<7} '
              f'commands={r["commands_ok"]} errors={r["command_errors"]} '
              f'review={r["needs_review"]} {r["seconds"]}s', flush=True)

    gate = Gate()
    interrupted = threading.Event()
    summary = output_dir / 'summary.csv'
    with stop_on_ctrl_c(gate, interrupted):
        pending = deque(targets)
        running = {}
        with ThreadPoolExecutor(max_workers=args.workers) as pool:
            while running or (pending and not gate.stop.is_set()):
                # Submit only what can start now, so a stop leaves nothing queued.
                while pending and len(running) < args.workers and not gate.stop.is_set():
                    host, address = pending.popleft()
                    future = pool.submit(worker, host, username, password, secret, commands,
                                         output_dir, args.timeout, args.impact_timeout, address,
                                         fex_settings.get(host, True), names[host], gate)
                    running[future] = host
                # The timeout lets Ctrl-C be handled on platforms where waits block signals.
                done, _ = wait(running, timeout=0.5, return_when=FIRST_COMPLETED)
                for future in done:
                    host = running.pop(future)
                    try:
                        r = future.result()
                    except Exception as e:
                        r = new_result(host)
                        r['error'] = f'Worker failed: {type(e).__name__}: {e}'
                    record(r)
        for host, _ in pending:
            r = new_result(host)
            r['connection'], r['error'] = 'NOT_ATTEMPTED', gate.reason
            record(r)
        columns = ['device','connection','status','version','commands_ok','command_errors',
                   'needs_review','impact','seconds','error']
        with summary.open('x', newline='', encoding='utf-8') as f:
            writer = csv.DictWriter(f, fieldnames=columns)
            writer.writeheader()
            writer.writerows(sorted(results, key=lambda x:x['device']))
    print(f'\nCompleted: {sum(r["connection"] == "SUCCESS" for r in results)}/{len(results)} connected')
    not_collected = sum(r['status'] == 'NOT_COLLECTED' for r in results)
    if not_collected:
        print(f'NOT COLLECTED: {not_collected} device(s). {gate.reason}')
    print(f'Summary: {summary.resolve()}')
    print('NOTE: REVIEW_OUTPUT is expected for impact checks; inspect them manually for ISSU/EPLD/BIOS and traffic disruption.')
    if interrupted.is_set():
        return 130
    return 1 if any(r['status'] in {'FAILED', 'NOT_COLLECTED'} for r in results) else 0


if __name__ == '__main__':
    raise SystemExit(main())

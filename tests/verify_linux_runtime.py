"""Exercise real Linux DNS setup/rollback in private mount, PID and network namespaces."""
import argparse
import hashlib
import http.server
import ipaddress
import json
import os
from pathlib import Path
import shutil
import signal
import socket
import ssl
import struct
import subprocess
import sys
import tempfile
import threading
import time

AGENT_DOMAINS = (
    'daily-cloudcode-pa.googleapis.com',
    'cloudcode-pa.googleapis.com',
    'generativelanguage.googleapis.com',
    'aicode.googleapis.com',
)
WEB_DOMAINS = ('gemini.google.com', 'aistudio.google.com')
DOH_HOST = 'doh.fixture.test'
HEALTH_NAME = 'antigravity-relay-health.invalid'


def build_dns_query(name, qtype=1, txid=42):
    labels = b''.join(bytes([len(x)]) + x.encode('ascii') for x in name.strip('.').split('.'))
    return struct.pack('!HHHHHH', txid, 0x0100, 1, 0, 0, 0) + labels + b'\0' + struct.pack('!HH', qtype, 1)


def build_dns_reply(data, smart, agent_address='192.0.2.44'):
    if len(data) < 12:
        raise ValueError('DNS query too short')
    end = 12
    while end < len(data) and data[end]:
        end += data[end] + 1
    if end + 5 > len(data):
        raise ValueError('Truncated DNS question')
    end += 1
    qtype = struct.unpack_from('!H', data, end)[0]
    question = data[12:end + 4]
    answer = b''
    if qtype in (1, 28):
        ip = (agent_address if smart else '192.0.2.123') if qtype == 1 else '2001:db8::123'
        raw = ipaddress.ip_address(ip).packed
        answer = b'\xc0\x0c' + struct.pack('!HHIH', qtype, 1, 60, len(raw)) + raw
    return data[:2] + struct.pack('!HHHHH', 0x8180, 1, int(bool(answer)), 0, 0) + question + answer


def extract_rcode(reply):
    return reply[3] & 0x0F


def four_log_roots_for(home_path):
    base = str(home_path).rstrip('/')
    return [
        f'{base}/.config/Antigravity/logs',
        f'{base}/.config/Antigravity IDE/logs',
        f'{base}/.config/Google Antigravity/logs',
        f'{base}/.gemini/antigravity-cli/log',
    ]


def make_clean_forwarder_env(cert=None, cert_dir=None):
    """Minimal systemd-like environment with NO HOME, SUDO_UID, SUDO_USER, or USER."""
    env = {'PATH': '/usr/sbin:/usr/bin:/sbin:/bin'}
    if cert is not None:
        env['SSL_CERT_FILE'] = str(cert)
    if cert_dir is not None:
        env['SSL_CERT_DIR'] = str(cert_dir)
    return env


def udp_network_config(addresses, log_roots):
    return {
        'doh': [],
        'extra_udp': [{'name': 'fixture', 'addresses': list(addresses)}],
        'disabled_providers': ['geohide.ru'],
        'provider_order': ['fixture'],
        'watch_region_errors': False,
        'log_roots': list(log_roots),
    }


def doh_network_config(doh_address, log_roots):
    return {
        'doh': [
            {
                'name': 'fixture-doh',
                'url': f'https://{DOH_HOST}/dns-query',
                'bootstrap': [doh_address],
            }
        ],
        'extra_udp': [],
        'disabled_providers': [],
        'provider_order': ['fixture-doh'],
        'watch_region_errors': False,
        'log_roots': list(log_roots),
    }


def resolve_resolvectl_path(resolved_binary, which_fn=shutil.which):
    """Locate resolvectl for both unpacked package trees and system /usr/lib/systemd installs."""
    resolved_binary = Path(resolved_binary)
    candidates = []
    if len(resolved_binary.parents) > 2:
        candidates.append(resolved_binary.parents[2] / 'usr' / 'bin' / 'resolvectl')
    if len(resolved_binary.parents) > 3:
        candidates.append(resolved_binary.parents[3] / 'usr' / 'bin' / 'resolvectl')
    found = which_fn('resolvectl')
    if found:
        candidates.append(Path(found))
    candidates.append(Path('/usr/bin/resolvectl'))
    for candidate in candidates:
        if candidate.is_file():
            return candidate
    raise FileNotFoundError(
        f'Could not locate resolvectl alongside {resolved_binary} or in PATH'
    )


def make_doh_handler(agent_address, counter, counter_lock):
    class DohHandler(http.server.BaseHTTPRequestHandler):
        protocol_version = 'HTTP/1.1'

        def do_POST(self):
            if self.path.split('?', 1)[0] != '/dns-query':
                self.send_response(404)
                self.send_header('Content-Length', '0')
                self.send_header('Connection', 'close')
                self.end_headers()
                return
            try:
                length = int(self.headers.get('Content-Length', '0'))
            except ValueError:
                length = -1
            if length < 12 or length > 65535:
                self.send_response(400)
                self.send_header('Content-Length', '0')
                self.send_header('Connection', 'close')
                self.end_headers()
                return
            body = self.rfile.read(length)
            try:
                reply = build_dns_reply(body, smart=True, agent_address=agent_address)
            except ValueError:
                self.send_response(400)
                self.send_header('Content-Length', '0')
                self.send_header('Connection', 'close')
                self.end_headers()
                return
            with counter_lock:
                counter['hits'] += 1
            self.send_response(200)
            self.send_header('Content-Type', 'application/dns-message')
            self.send_header('Content-Length', str(len(reply)))
            self.send_header('Connection', 'close')
            self.end_headers()
            self.wfile.write(reply)

        def log_message(self, *args):
            pass

    return DohHandler


def run_self_test():
    """Cross-platform unit self-check for wire DNS, DoH handler, env hygiene, and path helpers."""
    import urllib.request

    # 1. Wire DNS query/reply round-trip for A, AAAA, smart/plain, and EDNS0 queries.
    q_a = build_dns_query('cloudcode-pa.googleapis.com', qtype=1, txid=0x1234)
    r_smart = build_dns_reply(q_a, smart=True, agent_address='192.0.2.44')
    assert r_smart[:2] == b'\x12\x34'
    assert extract_rcode(r_smart) == 0
    assert r_smart.endswith(socket.inet_aton('192.0.2.44'))
    r_plain = build_dns_reply(q_a, smart=False, agent_address='192.0.2.44')
    assert r_plain.endswith(socket.inet_aton('192.0.2.123'))
    q_aaaa = build_dns_query('private.corp.test', qtype=28, txid=0x5678)
    r_aaaa = build_dns_reply(q_aaaa, smart=False)
    assert r_aaaa[:2] == b'\x56\x78'
    assert r_aaaa.endswith(ipaddress.ip_address('2001:db8::123').packed)

    # 2. Clean forwarder environment strips all user/home vars.
    clean = make_clean_forwarder_env()
    for forbidden in ('HOME', 'SUDO_UID', 'SUDO_USER', 'USER', 'LOGNAME', 'XDG_CONFIG_HOME'):
        assert forbidden not in clean, forbidden
    clean_tls = make_clean_forwarder_env(cert='/tmp/cert.pem', cert_dir='/tmp/empty')
    assert clean_tls['SSL_CERT_FILE'] == '/tmp/cert.pem'
    assert 'HOME' not in clean_tls and 'SUDO_UID' not in clean_tls

    # 3. 4 log roots & DoH-only config invariants.
    roots = four_log_roots_for('/tmp/fake-home')
    assert len(roots) == 4 and all(r.startswith('/') for r in roots)
    doh_cfg = doh_network_config('192.0.2.53', roots)
    assert doh_cfg['extra_udp'] == []
    assert len(doh_cfg['doh']) == 1 and doh_cfg['doh'][0]['url'].startswith('https://')
    assert doh_cfg['log_roots'] == roots

    # 4. resolvectl path resolution for both unpacked trees and system /usr/lib/systemd installs.
    with tempfile.TemporaryDirectory() as tmp1, tempfile.TemporaryDirectory() as tmp2, tempfile.TemporaryDirectory() as tmp3:
        pkg_usr = Path(tmp1)
        unpacked_usr_resolved = pkg_usr / 'usr' / 'lib' / 'systemd' / 'systemd-resolved'
        unpacked_usr_ctl = pkg_usr / 'usr' / 'bin' / 'resolvectl'
        unpacked_usr_resolved.parent.mkdir(parents=True)
        unpacked_usr_ctl.parent.mkdir(parents=True)
        unpacked_usr_resolved.write_bytes(b'')
        unpacked_usr_ctl.write_bytes(b'')
        assert resolve_resolvectl_path(unpacked_usr_resolved, which_fn=lambda _: None) == unpacked_usr_ctl

        pkg_lib = Path(tmp2)
        unpacked_lib_resolved = pkg_lib / 'lib' / 'systemd' / 'systemd-resolved'
        unpacked_lib_ctl = pkg_lib / 'usr' / 'bin' / 'resolvectl'
        unpacked_lib_resolved.parent.mkdir(parents=True)
        unpacked_lib_ctl.parent.mkdir(parents=True)
        unpacked_lib_resolved.write_bytes(b'')
        unpacked_lib_ctl.write_bytes(b'')
        assert resolve_resolvectl_path(unpacked_lib_resolved, which_fn=lambda _: None) == unpacked_lib_ctl

        fallback_root = Path(tmp3)
        sys_ctl = fallback_root / 'sys_resolvectl'
        sys_ctl.write_bytes(b'')
        sys_resolved = fallback_root / 'isolated' / 'lib' / 'systemd' / 'systemd-resolved'
        sys_resolved.parent.mkdir(parents=True)
        sys_resolved.write_bytes(b'')
        assert resolve_resolvectl_path(sys_resolved, which_fn=lambda _: str(sys_ctl)) == sys_ctl

    # 5. Live loopback POST /dns-query round-trip against DohHandler.
    counter = {'hits': 0}
    lock = threading.Lock()
    httpd = http.server.ThreadingHTTPServer(
        ('127.0.0.1', 0), make_doh_handler('192.0.2.44', counter, lock)
    )
    port = httpd.server_address[1]
    thread = threading.Thread(target=httpd.serve_forever, daemon=True)
    thread.start()
    try:
        req = urllib.request.Request(
            f'http://127.0.0.1:{port}/dns-query',
            data=q_a,
            method='POST',
            headers={
                'Content-Type': 'application/dns-message',
                'Accept': 'application/dns-message',
            },
        )
        with urllib.request.urlopen(req, timeout=5) as resp:
            assert resp.status == 200
            assert resp.headers.get('Content-Type') == 'application/dns-message'
            payload = resp.read()
        assert payload == r_smart
        assert counter['hits'] == 1
    finally:
        httpd.shutdown()
        httpd.server_close()

    print('PASS: verify_linux_runtime self-test (DNS wire, DoH handler, env_clear, resolvectl lookup)')


def run_linux_runtime(args):
    import grp
    import pwd

    binary = args.binary.resolve()
    if sys.platform != 'linux' or os.geteuid() != 0:
        raise SystemExit('Run as root on Linux; all runtime mutations occur in private namespaces.')
    if bool(args.resolved_binary) != bool(args.dbus_daemon):
        raise SystemExit('Pass both --resolved-binary and --dbus-daemon together.')
    if args.cli_fixture and not args.cli_version:
        pinned = json.loads((Path(__file__).resolve().parent / 'upstream-versions.json').read_text())
        args.cli_version = pinned['previous']['cli']['linux_amd64']['version']
    if not args.inside:
        command = [
            'unshare', '--mount', '--net', '--pid', '--fork', '--mount-proc',
            sys.executable, str(Path(__file__).resolve()), str(binary), '--inside',
        ]
        if args.cli_fixture:
            command.extend(['--cli-fixture', str(args.cli_fixture.resolve()), '--cli-version', args.cli_version])
        if args.resolved_binary:
            command.extend([
                '--resolved-binary', str(args.resolved_binary.resolve()),
                '--dbus-daemon', str(args.dbus_daemon.resolve()),
            ])
        subprocess.run(command, check=True, timeout=180)
        raise SystemExit(0)

    assert os.getpid() == 1, 'The test must be PID 1 in its private namespace'
    # util-linux <= 2.37 (Ubuntu 22.04) ignores SIGINT/SIGTERM in `unshare --fork`
    # before forking and leaks SIG_IGN into the child namespace; restore SIG_DFL
    # so spawned workers and daemons respond to SIGTERM normally.
    signal.signal(signal.SIGTERM, signal.SIG_DFL)
    signal.signal(signal.SIGINT, signal.SIG_DFL)
    subprocess.run(['mount', '--make-rprivate', '/'], check=True)
    work = Path(tempfile.mkdtemp(prefix='ag-linux-runtime-'))
    shutil.copytree('/etc', work / 'etc', symlinks=True)
    subprocess.run(['mount', '--bind', str(work / 'etc'), '/etc'], check=True)
    for directory in ['/var/lib', '/run']:
        subprocess.run(['mount', '-t', 'tmpfs', 'tmpfs', directory], check=True)
    for directory in ['/run/lock', '/run/shm', '/run/user']:
        Path(directory).mkdir(exist_ok=True)
    subprocess.run(['ip', 'link', 'set', 'lo', 'up'], check=True)

    agent_address = '192.0.2.44'
    doh_address = '192.0.2.53'
    subprocess.run(['ip', 'address', 'add', f'{agent_address}/32', 'dev', 'lo'], check=True)
    subprocess.run(['ip', 'address', 'add', f'{doh_address}/32', 'dev', 'lo'], check=True)

    home = work / 'home'
    home.mkdir()
    os.chown(home, 65534, 65534)
    passwd = Path('/etc/passwd')
    passwd.write_text(
        '\n'.join(
            ':'.join(fields[:5] + [str(home)] + fields[6:]) if fields[0] == 'nobody' else ':'.join(fields)
            for fields in (line.split(':') for line in passwd.read_text().splitlines())
        ) + '\n'
    )

    resolv = Path('/etc/resolv.conf')
    if resolv.is_symlink():
        resolv.unlink()
    original = b'# private resolver\nsearch corp.test\nnameserver 127.0.0.1\noptions timeout:1 attempts:1\n'
    resolv.write_bytes(original)
    hosts = Path('/etc/hosts')
    original_hosts = hosts.read_bytes()

    def dns_server(address, smart, scope=0):
        ipv6 = ':' in address
        server = socket.socket(socket.AF_INET6 if ipv6 else socket.AF_INET, socket.SOCK_DGRAM)
        server.bind((address, 53, 0, scope) if ipv6 else (address, 53))

        def serve():
            while True:
                try:
                    data, peer = server.recvfrom(65535)
                except OSError:
                    break
                try:
                    reply = build_dns_reply(data, smart, agent_address=agent_address)
                    server.sendto(reply, peer)
                except (OSError, ValueError):
                    pass

        threading.Thread(target=serve, daemon=True).start()
        return server

    dns_server('127.0.0.1', False)
    dns_server('127.0.0.2', True)

    cert, key = work / 'cert.pem', work / 'key.pem'
    san_domains = [*AGENT_DOMAINS, *WEB_DOMAINS, DOH_HOST]
    subprocess.run(
        [
            'openssl', 'req', '-x509', '-newkey', 'rsa:2048', '-nodes',
            '-keyout', str(key), '-out', str(cert), '-days', '1',
            '-subj', '/CN=Antigravity isolated test',
            '-addext', 'subjectAltName=' + ','.join('DNS:' + d for d in san_domains),
        ],
        check=True,
        capture_output=True,
    )

    class AgentHandler(http.server.BaseHTTPRequestHandler):
        protocol_version = 'HTTP/1.1'

        def do_GET(self):
            self.send_response(401)
            self.send_header('Content-Length', '0')
            self.send_header('Connection', 'close')
            self.end_headers()

        do_HEAD = do_GET

        def log_message(self, *args):
            pass

    agent_server = http.server.ThreadingHTTPServer((agent_address, 443), AgentHandler)
    agent_ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    agent_ctx.load_cert_chain(cert, key)
    agent_server.socket = agent_ctx.wrap_socket(agent_server.socket, server_side=True)
    threading.Thread(target=agent_server.serve_forever, daemon=True).start()

    doh_counter = {'hits': 0}
    doh_lock = threading.Lock()
    doh_server = http.server.ThreadingHTTPServer(
        (doh_address, 443), make_doh_handler(agent_address, doh_counter, doh_lock)
    )
    doh_ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    doh_ctx.load_cert_chain(cert, key)
    doh_server.socket = doh_ctx.wrap_socket(doh_server.socket, server_side=True)
    threading.Thread(target=doh_server.serve_forever, daemon=True).start()

    config = home / '.config/AntigravityBypass/network'
    config.mkdir(parents=True)
    four_log_roots = four_log_roots_for(home)
    state_dir = Path('/var/lib/antigravity_bypass_russia')

    def write_network_config(payload):
        (config / 'network.json').write_text(json.dumps(payload))

    write_network_config(udp_network_config(['127.0.0.2'], four_log_roots))
    environment = dict(
        os.environ,
        SUDO_UID='65534',
        SUDO_USER='nobody',
        HOME=str(home),
        SSL_CERT_FILE=str(cert),
        SSL_CERT_DIR=str(work / 'empty-certs'),
    )

    def run(*arguments, success=True):
        result = subprocess.run([str(binary), *arguments], env=environment, capture_output=True, text=True, timeout=70)
        if success and result.returncode:
            for path in state_dir.glob('*.log'):
                print(path.name, path.read_text()[-5000:], flush=True)
        assert (result.returncode == 0) == success, (arguments, result.returncode, result.stdout, result.stderr)
        return result

    def query(name, qtype=1, tcp=False, host='127.0.0.55', port=53, timeout=5):
        packet = build_dns_query(name, qtype=qtype)
        sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM if tcp else socket.SOCK_DGRAM)
        sock.settimeout(timeout)
        with sock:
            sock.connect((host, port))
            if tcp:
                sock.sendall(struct.pack('!H', len(packet)) + packet)
                length = struct.unpack('!H', sock.recv(2))[0]
                reply = b''
                while len(reply) < length:
                    chunk = sock.recv(length - len(reply))
                    if not chunk:
                        break
                    reply += chunk
                return reply
            sock.send(packet)
            return sock.recv(65535)

    def wait_for_relay_ready(host='127.0.0.55', timeout=5.0):
        deadline = time.monotonic() + timeout
        loopback = socket.inet_aton('127.0.0.1')
        while time.monotonic() < deadline:
            try:
                health_ok = query(HEALTH_NAME, host=host, port=15353, timeout=0.4).endswith(loopback)
                dns_ok = query(HEALTH_NAME, host=host, port=53, timeout=0.4).endswith(loopback)
                if health_ok and dns_ok:
                    return
            except OSError:
                pass
            time.sleep(0.05)
        raise AssertionError(f'Relay on {host} did not become ready within {timeout}s')

    # --- 1. Core Linux setup, resolver, browser suffixes, private DNS, AAAA, TCP, rollback ---
    run('dns')
    applied = resolv.read_bytes()
    assert b'nameserver 127.0.0.55' in applied and b'search corp.test' in applied
    assert f'{agent_address} gemini.google.com'.encode() not in hosts.read_bytes(), (
        'Browser DNS must use the resolver, not incidental hosts pins'
    )
    assert query('gemini.google.com').endswith(socket.inet_aton(agent_address))
    assert query('api.aistudio.google.com').endswith(socket.inet_aton(agent_address))
    assert query('private.corp.test').endswith(socket.inet_aton('192.0.2.123'))
    assert query('private.corp.test', 28).endswith(ipaddress.ip_address('2001:db8::123').packed)
    assert query('private.corp.test', tcp=True).endswith(socket.inet_aton('192.0.2.123'))
    assert {x[4][0] for x in socket.getaddrinfo('gemini.google.com', 443, socket.AF_INET)} == {agent_address}
    print('PASS: real Linux setup, system resolver, browser suffixes, private DNS, AAAA and TCP', flush=True)

    run('dns')
    assert resolv.read_bytes() == applied
    print('PASS: repeated setup restarts the standalone worker without systemd', flush=True)

    resolv.write_bytes(applied + b'# changed by another program\n')
    run('rollback', success=False)
    assert query('gemini.google.com').endswith(socket.inet_aton(agent_address))
    assert resolv.read_bytes().endswith(b'# changed by another program\n')
    resolv.write_bytes(applied)
    run('rollback')
    assert resolv.read_bytes() == original and hosts.read_bytes() == original_hosts
    assert not (state_dir / 'linux-dns.json').exists()
    run('rollback')
    print('PASS: concurrent DNS edits block teardown; exact rollback is repeatable', flush=True)

    # --- 2. Offline HTTPS/DoH-only setup (zero extra_udp) + pre-pin relay DoH resolution ---
    write_network_config(doh_network_config(doh_address, four_log_roots))
    with doh_lock:
        doh_counter['hits'] = 0
    run('dns')
    with doh_lock:
        hits_after_setup = doh_counter['hits']
    assert hits_after_setup >= 5, f'Expected local HTTPS/DoH mock hits during setup, got {hits_after_setup}'
    assert b'nameserver 127.0.0.55' in resolv.read_bytes()
    assert query('gemini.google.com').endswith(socket.inet_aton(agent_address))
    assert query('private.corp.test').endswith(socket.inet_aton('192.0.2.123'))
    assert {x[4][0] for x in socket.getaddrinfo('gemini.google.com', 443, socket.AF_INET)} == {agent_address}
    run('rollback')
    assert resolv.read_bytes() == original and hosts.read_bytes() == original_hosts
    assert not (state_dir / 'linux-dns.json').exists()
    print(f'PASS: offline HTTPS/DoH-only setup ({hits_after_setup} DoH POSTs), relay resolution and exact rollback', flush=True)

    # --- 3. Clean-environment (env_clear, NO HOME/SUDO_UID/USER) forwarder test with 4 log_roots ---
    # Guards against the v3.1.0 systemd regression (#73/#75/#94/#103) where cli_log_root()
    # expanded "~" literally without HOME/SUDO_UID and broke config::validate() with SERVFAIL.
    state_dir.mkdir(parents=True, exist_ok=True)
    for stale in ('proxy_rank.conf', 'iface.conf', 'dns_relay.log'):
        (state_dir / stale).unlink(missing_ok=True)
    assert hosts.read_bytes() == original_hosts
    (state_dir / 'network-user.json').write_text(
        json.dumps({'directory': str(config), 'log_roots': four_log_roots})
    )

    for mode, cfg, worker_env in (
        (
            'UDP',
            udp_network_config(['127.0.0.2'], four_log_roots),
            make_clean_forwarder_env(),
        ),
        (
            'DoH',
            doh_network_config(doh_address, four_log_roots),
            make_clean_forwarder_env(cert=cert, cert_dir=work / 'empty-certs'),
        ),
    ):
        write_network_config(cfg)
        (state_dir / 'dns_relay.log').unlink(missing_ok=True)
        with doh_lock:
            doh_counter['hits'] = 0
        clean_worker = subprocess.Popen(
            [str(binary), '--dns-forwarder'],
            env=worker_env,
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
        )
        try:
            wait_for_relay_ready()
            for host in ('cloudcode-pa.googleapis.com', 'daily-cloudcode-pa.googleapis.com', 'gemini.google.com'):
                reply = query(host)
                assert extract_rcode(reply) == 0, f'{mode} clean-env SERVFAIL/error for {host}: rcode={extract_rcode(reply)}'
                assert reply.endswith(socket.inet_aton(agent_address)), f'{mode} clean-env wrong answer for {host}'
            if mode == 'DoH':
                with doh_lock:
                    assert doh_counter['hits'] >= 2, f'Expected DoH queries in clean-env worker, got {doh_counter["hits"]}'
            relay_log = state_dir / 'dns_relay.log'
            if relay_log.exists():
                log_text = relay_log.read_text(errors='replace')
                assert 'resolver_pool::load_shared' not in log_text, log_text
                assert 'FATAL:' not in log_text, log_text
        finally:
            clean_worker.terminate()
            clean_worker.wait(timeout=5)
    print('PASS: clean-environment (env_clear, no HOME/SUDO_UID/USER) forwarder with 4 log_roots resolves via UDP and DoH', flush=True)

    # --- 4. Dummy/mock TUN VPN interface scenario (#75/#94) ---
    tun_dns_sock = None
    try:
        subprocess.run(['ip', 'link', 'add', 'ageth0', 'type', 'dummy'], check=True)
        subprocess.run(['ip', 'addr', 'add', '198.51.100.10/24', 'dev', 'ageth0'], check=True)
        subprocess.run(['ip', 'link', 'set', 'ageth0', 'up'], check=True)
        subprocess.run(['ip', 'route', 'add', 'default', 'via', '198.51.100.11', 'dev', 'ageth0'], check=True)
        subprocess.run(['ip', 'link', 'add', 'tun0', 'type', 'dummy'], check=True)
        subprocess.run(['ip', 'addr', 'add', '198.18.0.1/15', 'dev', 'tun0'], check=True)
        subprocess.run(['ip', 'link', 'set', 'tun0', 'up'], check=True)
        subprocess.run(['ip', 'route', 'add', '8.8.8.8/32', 'dev', 'tun0'], check=True)

        tun_dns_sock = dns_server('198.51.100.10', True)
        write_network_config(udp_network_config(['198.51.100.10'], four_log_roots))
        run('dns')
        iface_conf = state_dir / 'iface.conf'
        if iface_conf.exists():
            recorded_iface = iface_conf.read_text().strip()
            assert recorded_iface != str(socket.if_nametoindex('tun0')), (
                f'TUN interface tun0 must never be selected as physical egress (iface.conf={recorded_iface})'
            )
        assert query('gemini.google.com').endswith(socket.inet_aton(agent_address))
        assert query('private.corp.test').endswith(socket.inet_aton('192.0.2.123'))
        run('rollback')
        assert resolv.read_bytes() == original and hosts.read_bytes() == original_hosts
        print('PASS: dummy TUN VPN (198.18.0.1/15) avoids binding egress to tun0 and rolls back cleanly', flush=True)
    finally:
        if tun_dns_sock is not None:
            tun_dns_sock.close()
        subprocess.run(['ip', 'link', 'del', 'tun0'], check=False, capture_output=True)
        subprocess.run(['ip', 'link', 'del', 'ageth0'], check=False, capture_output=True)
        (state_dir / 'iface.conf').unlink(missing_ok=True)
        write_network_config(udp_network_config(['127.0.0.2'], four_log_roots))

    # --- 5. Optional CLI fixture lsof + patch + rollback checks ---
    if args.cli_fixture:
        cli = work / 'agy'
        shutil.copyfile(args.cli_fixture, cli)
        cli.chmod(0o755)
        stock = hashlib.sha256(cli.read_bytes()).digest()
        fake = work / 'failed-lsof'
        fake.write_text('#!/bin/sh\nexit 2\n')
        fake.chmod(0o755)
        lsof = shutil.which('lsof')
        subprocess.run(['mount', '--bind', str(fake), lsof], check=True)
        run('patch-files', str(cli), success=False)
        assert hashlib.sha256(cli.read_bytes()).digest() == stock
        subprocess.run(['umount', lsof], check=True)
        real_lsof = work / 'real-lsof'
        shutil.copyfile(lsof, real_lsof)
        real_lsof.chmod(0o755)
        fake.write_text('#!/missing-lsof-interpreter\n')
        subprocess.run(['mount', '--bind', str(fake), lsof], check=True)
        run('patch-files', str(cli), success=False)
        assert hashlib.sha256(cli.read_bytes()).digest() == stock
        subprocess.run(['umount', lsof], check=True)
        fake.write_text('#!/bin/sh\necho "lsof: WARNING: can\'t stat() ext4 file system /opt" >&2\nexit 1\n')
        subprocess.run(['mount', '--bind', str(fake), lsof], check=True)
        run('patch-files', str(cli), success=False)
        assert hashlib.sha256(cli.read_bytes()).digest() == stock
        subprocess.run(['umount', lsof], check=True)
        fake.write_text(
            '#!/bin/sh\n'
            'echo "lsof: WARNING: can\'t stat() fuse.portal file system /run/user/1000/doc" >&2\n'
            'echo "    Output information may be incomplete." >&2\n'
            'echo "lsof: WARNING: can\'t stat() fuse.portal file system /mnt/wslg/run/user/1000/doc" >&2\n'
            'echo "    Output information may be incomplete." >&2\n'
            'echo "lsof: WARNING: can\'t stat() fuse.gvfsd-fuse file system /run/user/1000/gvfs" >&2\n'
            'echo "    Output information may be incomplete." >&2\n'
            f'exec "{real_lsof}" "$@"\n'
        )
        subprocess.run(['mount', '--bind', str(fake), lsof], check=True)
        with cli.open('rb'):
            busy = run('patch-files', str(cli), success=False)
            assert f'(PID {os.getpid()})' in busy.stdout + busy.stderr, busy
            assert hashlib.sha256(cli.read_bytes()).digest() == stock
        run('patch-files', str(cli))
        assert hashlib.sha256(cli.read_bytes()).digest() != stock
        version = subprocess.run([str(cli), '--version'], env=environment, capture_output=True, text=True, timeout=20)
        assert version.returncode == 0 and args.cli_version in version.stdout, version
        run('patch-files', str(cli))
        run('rollback', str(cli))
        assert hashlib.sha256(cli.read_bytes()).digest() == stock
        subprocess.run(['umount', lsof], check=True)
        print('PASS: missing/failed lsof and unknown warnings block writes; unrelated desktop FUSE warnings allow patching but preserve real holders', flush=True)
        print(f'PASS: native CLI {args.cli_version} patch, execution, repeat patch and exact rollback with desktop FUSE warnings', flush=True)

    # --- 6. Real systemd-resolved + D-Bus tests (including foreign resolv.conf #73 & stub mode) ---
    if args.resolved_binary:
        try:
            resolve_pw = pwd.getpwnam('systemd-resolve')
            resolve_uid, resolve_gid = resolve_pw.pw_uid, resolve_pw.pw_gid
        except KeyError:
            resolve_uid, resolve_gid = 991, 991
            with Path('/etc/passwd').open('a') as file:
                file.write('systemd-resolve:x:991:991::/run/systemd/resolve:/usr/sbin/nologin\n')
            try:
                grp.getgrnam('systemd-resolve')
            except KeyError:
                with Path('/etc/group').open('a') as file:
                    file.write('systemd-resolve:x:991:\n')
        Path('/run/systemd/resolve').mkdir(parents=True, exist_ok=True)
        Path('/run/systemd/system').mkdir(parents=True, exist_ok=True)
        os.chown('/run/systemd/resolve', resolve_uid, resolve_gid)

        resolvectl_src = resolve_resolvectl_path(args.resolved_binary)
        target_resolvectl = Path('/usr/bin/resolvectl')
        if not target_resolvectl.exists() or resolvectl_src.resolve() != target_resolvectl.resolve():
            for directory in ['bin-upper', 'bin-work']:
                (work / directory).mkdir(exist_ok=True)
            subprocess.run(
                [
                    'mount', '-t', 'overlay', 'overlay', '-o',
                    f'lowerdir=/usr/bin,upperdir={work}/bin-upper,workdir={work}/bin-work', '/usr/bin',
                ],
                check=True,
            )
            shutil.copyfile(resolvectl_src, target_resolvectl)
            target_resolvectl.chmod(0o755)

        bus_config = work / 'bus.conf'
        Path('/run/dbus').mkdir(parents=True, exist_ok=True)
        bus_config.write_text(
            '<busconfig><type>system</type><listen>unix:path=/run/dbus/system_bus_socket</listen>'
            '<policy context="default"><allow user="*"/><allow own="*"/><allow send_destination="*"/>'
            '<allow receive_sender="*"/></policy></busconfig>'
        )
        bus_log = (work / 'bus.log').open('w')
        bus = subprocess.Popen(
            [str(args.dbus_daemon), '--nofork', '--config-file=' + str(bus_config)],
            stdout=bus_log,
            stderr=bus_log,
        )
        resolved = None
        agtest_dns_sock = None
        try:
            for _ in range(50):
                if Path('/run/dbus/system_bus_socket').exists():
                    break
                time.sleep(0.1)
            Path('/etc/systemd').mkdir(parents=True, exist_ok=True)
            shutil.rmtree('/etc/systemd/resolved.conf.d', ignore_errors=True)
            Path('/etc/systemd/resolved.conf').write_text('[Resolve]\nDNSSEC=no\nDNSStubListener=yes\n')
            resolved_log = (work / 'resolved.log').open('w')
            resolved = subprocess.Popen(
                [str(args.resolved_binary)],
                env=dict(
                    os.environ,
                    SYSTEMD_LOG_LEVEL='debug',
                    DBUS_SYSTEM_BUS_ADDRESS='unix:path=/run/dbus/system_bus_socket',
                ),
                stdout=resolved_log,
                stderr=resolved_log,
            )
            for _ in range(50):
                result = subprocess.run(['resolvectl', 'status'], capture_output=True)
                if result.returncode == 0:
                    break
                time.sleep(0.1)
            assert result.returncode == 0, (
                result.stdout.decode(), result.stderr.decode(),
                (work / 'bus.log').read_text(), (work / 'resolved.log').read_text(),
            )
            subprocess.run(['ip', 'link', 'add', 'agtest0', 'type', 'dummy'], check=True)
            subprocess.run(['ip', 'addr', 'add', '198.51.100.1/24', 'dev', 'agtest0'], check=True)
            subprocess.run(['ip', 'link', 'set', 'agtest0', 'up'], check=True)
            subprocess.run(['resolvectl', 'dns', 'agtest0', '127.0.0.1'], check=True)
            subprocess.run(['resolvectl', 'domain', 'agtest0', 'corp.test'], check=True)

            plan = state_dir / 'linux-dns.json'
            state_dir.mkdir(parents=True, exist_ok=True)
            (state_dir / 'network-user.json').write_text(
                json.dumps({'directory': str(config), 'log_roots': four_log_roots})
            )
            plan.write_text(
                json.dumps({
                    'servers': ['127.0.0.1'],
                    'backend': {'Resolved': {'interface': 'agtest0', 'domains': ['corp.test'], 'default_route': False}},
                })
            )
            worker = subprocess.Popen(
                [str(binary), '--dns-forwarder'],
                env=make_clean_forwarder_env(),
                stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL,
            )
            try:
                wait_for_relay_ready()
                run('--linux-dns-apply')
                result = subprocess.run(['resolvectl', 'query', '-4', 'gemini.google.com'], capture_output=True, text=True, timeout=12)
                assert result.returncode == 0 and agent_address in result.stdout, (
                    result.stdout, result.stderr, (work / 'resolved.log').read_text(),
                )
                run('rollback')
                assert '127.0.0.1' in subprocess.check_output(['resolvectl', 'dns', 'agtest0'], text=True)
                assert subprocess.check_output(['resolvectl', 'domain', 'agtest0'], text=True).strip().endswith('corp.test')

                subprocess.run(['ip', '-6', 'addr', 'add', 'fe80::53/64', 'dev', 'agtest0', 'nodad'], check=True)
                dns_server('fe80::53', False, socket.if_nametoindex('agtest0'))
                subprocess.run(['resolvectl', 'dns', 'agtest0', 'fe80::53'], check=True)
                plan.write_text(
                    json.dumps({
                        'servers': ['fe80::53'],
                        'backend': {'Resolved': {'interface': 'agtest0', 'domains': ['corp.test'], 'default_route': False}},
                    })
                )
                run('--linux-dns-apply')
                assert query('private.corp.test').endswith(socket.inet_aton('192.0.2.123')), (
                    'Original link-local IPv6 DNS must retain its interface scope'
                )
                run('rollback')
                assert 'fe80::53' in subprocess.check_output(['resolvectl', 'dns', 'agtest0'], text=True)
                print('PASS: original link-local IPv6 DNS remains reachable through its interface', flush=True)
            finally:
                worker.terminate()
                worker.wait(timeout=5)

            Path('/run/systemd/system').rmdir()
            subprocess.run(['resolvectl', 'dns', 'agtest0', '127.0.0.1'], check=True)
            subprocess.run(['resolvectl', 'domain', 'agtest0', ''], check=True)
            subprocess.run(['ip', 'route', 'add', '8.8.8.8/32', 'dev', 'agtest0'], check=True)
            agtest_dns_sock = dns_server('198.51.100.1', True)
            write_network_config(udp_network_config(['198.51.100.1'], four_log_roots))

            # 6a. Foreign resolv.conf mode (#73): systemd-resolved is running and answers resolvectl,
            #     but /etc/resolv.conf is a regular file pointing to a non-stub DNS (127.0.0.1).
            #     Setup must choose Backend::File instead of mutating systemd-resolved.
            resolv.write_bytes(original)
            status_text = subprocess.check_output(['resolvectl', 'status'], text=True)
            assert 'foreign' in status_text.lower(), status_text
            run('dns')
            foreign_plan = json.loads(plan.read_text())
            assert 'File' in foreign_plan['backend'], foreign_plan
            assert b'nameserver 127.0.0.55' in resolv.read_bytes()
            assert '127.0.0.1' in subprocess.check_output(['resolvectl', 'dns', 'agtest0'], text=True)
            assert {x[4][0] for x in socket.getaddrinfo('gemini.google.com', 443, socket.AF_INET)} == {agent_address}
            run('rollback')
            assert resolv.read_bytes() == original and not plan.exists()
            print('PASS: foreign resolv.conf mode with active systemd-resolved falls back to Backend::File (#73)', flush=True)

            # 6b. Foreign symlink /etc/resolv.conf must be rejected without modifying target.
            foreign_target = work / 'foreign-resolv.conf'
            foreign_target.write_text('nameserver 127.0.0.1\n')
            resolv.unlink()
            resolv.symlink_to(foreign_target)
            run('dns', success=False)
            assert resolv.is_symlink() and foreign_target.read_text() == 'nameserver 127.0.0.1\n'
            resolv.unlink()
            print('PASS: foreign symlink resolv.conf is refused without mutation', flush=True)

            # 6c. Full systemd-resolved stub mode (nameserver 127.0.0.53).
            resolv.write_text('nameserver 127.0.0.53\n')
            run('dns')
            prepared = json.loads(plan.read_text())
            assert prepared['backend']['Resolved']['interface'] == 'agtest0'
            assert prepared['backend']['Resolved']['domains'] == []
            assert prepared['backend']['Resolved']['default_route'] is True
            assert {x[4][0] for x in socket.getaddrinfo('fresh.aistudio.google.com', 443, socket.AF_INET)} == {agent_address}
            ordinary = subprocess.run(['resolvectl', 'query', '-4', 'public.example.com'], capture_output=True, text=True, timeout=12)
            assert ordinary.returncode == 0 and '192.0.2.123' in ordinary.stdout, (ordinary.stdout, ordinary.stderr)
            run('dns')
            assert json.loads(plan.read_text()) == prepared
            run('rollback')
            assert subprocess.check_output(['resolvectl', 'domain', 'agtest0'], text=True).strip().endswith(':')
            print('PASS: full systemd-resolved setup detects an empty-domain interface and keeps ordinary DNS available', flush=True)

            # 6d. Managed systemd-resolved stub symlink (/run/systemd/resolve/stub-resolv.conf).
            stub_resolv = Path('/run/systemd/resolve/stub-resolv.conf')
            if stub_resolv.is_file():
                resolv.unlink()
                resolv.symlink_to(stub_resolv)
                run('dns')
                symlink_plan = json.loads(plan.read_text())
                assert symlink_plan['backend']['Resolved']['interface'] == 'agtest0'
                run('rollback')
                assert not plan.exists()
                resolv.unlink()
                print('PASS: managed /run/systemd/resolve/stub-resolv.conf symlink uses Backend::Resolved cleanly', flush=True)

            resolv.write_bytes(original)
            print('PASS: real systemd-resolved routing, per-link settings and exact DNS/domain rollback', flush=True)
        finally:
            if resolved is not None:
                resolved.terminate()
                resolved.wait(timeout=5)
            bus.terminate()
            bus.wait(timeout=5)
            if agtest_dns_sock is not None:
                agtest_dns_sock.close()
            subprocess.run(['ip', 'link', 'del', 'agtest0'], check=False, capture_output=True)
            (state_dir / 'iface.conf').unlink(missing_ok=True)
            if resolv.is_symlink():
                resolv.unlink()
            resolv.write_bytes(original)
            write_network_config(udp_network_config(['127.0.0.2'], four_log_roots))

    # --- 7. Present manager failing to register unit must not report success or launch fallback worker ---
    Path('/run/systemd/system').mkdir(parents=True, exist_ok=True)
    failed = work / 'failed-systemctl'
    failed.write_text('#!/bin/sh\necho test-manager-failure >&2\nexit 2\n')
    failed.chmod(0o755)
    subprocess.run(['mount', '--bind', str(failed), shutil.which('systemctl')], check=True)
    run('dns', success=False)
    assert resolv.read_bytes() == original
    subprocess.run(
        ['systemd-analyze', 'verify', '--man=no', '/etc/systemd/system/antigravity-bypass-russia.service'],
        check=True,
        capture_output=True,
    )
    print('PASS: systemd failure is reported without switching DNS or starting a fallback worker', flush=True)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('binary', nargs='?', type=Path)
    parser.add_argument('--cli-fixture', type=Path)
    parser.add_argument('--cli-version', help='Expected CLI fixture version (default: pinned Linux CLI)')
    parser.add_argument('--resolved-binary', type=Path)
    parser.add_argument('--dbus-daemon', type=Path)
    parser.add_argument('--self-test', action='store_true', help='Run offline cross-platform helper self-tests')
    parser.add_argument('--inside', action='store_true', help=argparse.SUPPRESS)
    args = parser.parse_args()
    if args.self_test:
        run_self_test()
        return
    if args.binary is None:
        parser.error('binary is required unless --self-test is passed')
    run_linux_runtime(args)


if __name__ == '__main__':
    main()

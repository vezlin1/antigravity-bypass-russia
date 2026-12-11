"""Report changes to Google's published versions, CLI checksums, and VS Code extension."""

import argparse
import http.client
import ipaddress
import json
import os
from pathlib import Path
import re
import socket
import ssl
import struct
import urllib.parse
import urllib.request

ROOT = Path(__file__).resolve().parents[1]
CLI_MANIFESTS = "https://antigravity-cli-auto-updater-974169037036.us-central1.run.app/manifests/"
CLI_FIELDS = ("version", "url", "sha512")
OPENVSX_API = "https://open-vsx.org/api"
MARKETPLACE_QUERY_URL = (
    "https://marketplace.visualstudio.com/_apis/public/gallery/extensionquery"
)
USER_AGENT = "antigravity-compatibility-check"
SEMVER_RE = re.compile(r"^\d+\.\d+\.\d+(?:[-+][0-9A-Za-z.-]+)?$")


def read(url, *, data=None, headers=None, timeout=30):
    req_headers = {"User-Agent": USER_AGENT}
    if headers:
        req_headers.update(headers)
    request = urllib.request.Request(url, data=data, headers=req_headers)
    with urllib.request.urlopen(request, timeout=timeout) as response:
        return response.read().decode("utf-8")


def parse_openvsx_version(payload):
    data = json.loads(payload) if isinstance(payload, str) else payload
    if not isinstance(data, dict):
        raise ValueError("unexpected OpenVSX response type")
    if data.get("error"):
        raise ValueError(f"OpenVSX error: {data['error']}")
    version = data.get("version")
    if not isinstance(version, str) or not SEMVER_RE.fullmatch(version):
        raise ValueError(f"invalid OpenVSX version: {version!r}")
    return version


def parse_marketplace_version(payload, extension_id):
    data = json.loads(payload) if isinstance(payload, str) else payload
    if not isinstance(data, dict):
        raise ValueError("unexpected Marketplace response type")
    results = data.get("results")
    if not isinstance(results, list) or not results:
        raise ValueError("empty Marketplace results")
    extensions = results[0].get("extensions") if isinstance(results[0], dict) else None
    if not isinstance(extensions, list) or not extensions:
        raise ValueError(f"extension {extension_id} not found on Marketplace")
    target = extension_id.lower()
    matched = None
    for ext in extensions:
        if not isinstance(ext, dict):
            continue
        publisher = (ext.get("publisher") or {}).get("publisherName", "")
        name = ext.get("extensionName", "")
        if f"{publisher}.{name}".lower() == target:
            matched = ext
            break
    if matched is None:
        raise ValueError(f"extension {extension_id} absent from Marketplace match list")
    versions = matched.get("versions")
    if not isinstance(versions, list) or not versions or not isinstance(versions[0], dict):
        raise ValueError("Marketplace extension has no version entries")
    version = versions[0].get("version")
    if not isinstance(version, str) or not SEMVER_RE.fullmatch(version):
        raise ValueError(f"invalid Marketplace version: {version!r}")
    return version


def fetch_openvsx_version(extension_id, reader=read):
    if "." not in extension_id:
        raise ValueError(f"invalid extension id: {extension_id!r}")
    publisher, name = extension_id.split(".", 1)
    url = (
        f"{OPENVSX_API}/"
        f"{urllib.parse.quote(publisher, safe='')}/"
        f"{urllib.parse.quote(name, safe='')}"
    )
    return parse_openvsx_version(reader(url, headers={"Accept": "application/json"}))


def fetch_marketplace_version(extension_id, reader=read):
    body = json.dumps(
        {
            "filters": [
                {
                    "criteria": [
                        {"filterType": 7, "value": extension_id},
                    ]
                }
            ],
            "flags": 16,
        }
    ).encode("utf-8")
    payload = reader(
        MARKETPLACE_QUERY_URL,
        data=body,
        headers={
            "Content-Type": "application/json",
            "Accept": "application/json;api-version=3.0-preview.1",
        },
    )
    return parse_marketplace_version(payload, extension_id)


def check_vscode_extension(pin, fetchers=None):
    """Compare pinned VS Code extension version against OpenVSX and/or Marketplace (read-only)."""
    ext_id = pin["id"]
    expected = pin["version"]
    sources = pin.get("sources") or ["openvsx", "marketplace"]
    registry_fetchers = fetchers or {
        "openvsx": fetch_openvsx_version,
        "marketplace": fetch_marketplace_version,
    }
    observed = {}
    errors = {}
    for source in sources:
        fetcher = registry_fetchers.get(source)
        if fetcher is None:
            errors[source] = f"unknown source {source!r}"
            continue
        try:
            observed[source] = fetcher(ext_id)
        except (OSError, ValueError, KeyError, TypeError, IndexError) as exc:
            errors[source] = str(exc)

    if not observed:
        detail = "; ".join(f"{src}: {err}" for src, err in errors.items()) or "no sources configured"
        return "ERROR", f"ERROR VSCODE_EXTENSION ({ext_id}): {detail}"

    summary = ", ".join(f"{src}={ver}" for src, ver in observed.items())
    if errors:
        failed_sources = ", ".join(f"{src}=unavailable" for src in errors)
        summary = f"{summary} ({failed_sources})"
    versions = set(observed.values())
    if versions == {expected}:
        return "PASS", f"PASS VSCODE_EXTENSION ({ext_id}): {expected} ({summary})"
    return (
        "CHANGED",
        f"CHANGED VSCODE_EXTENSION ({ext_id}): pinned {expected}; published {summary}",
    )


RU_TSPU_NOTICE = (
    "NOTE: --check-doh checks global bootstrap A-record drift, RFC 8484 substitution, "
    "and TLS+HTTP liveness. RU-ISP TSPU blocking is NOT visible from non-RU networks; "
    "always verify candidate default changes from a Russian residential ISP."
)


def parse_default_doh_providers(config_text=None):
    """Extract default DohProvider entries directly from src/net/config.rs."""
    if config_text is None:
        config_text = (ROOT / "src/net/config.rs").read_text(encoding="utf-8")
    impl_match = re.search(
        r"impl\s+Default\s+for\s+Config\s*\{(?P<body>.*?)^\}",
        config_text,
        flags=re.DOTALL | re.MULTILINE,
    )
    if not impl_match:
        raise ValueError("could not find `impl Default for Config` in src/net/config.rs")
    body = impl_match.group("body")
    providers = []
    for block in re.finditer(r"DohProvider\s*\{(?P<fields>.*?)\}", body, flags=re.DOTALL):
        fields = block.group("fields")
        name_m = re.search(r'name:\s*"([^"]+)"', fields)
        url_m = re.search(r'url:\s*"([^"]+)"', fields)
        boot_m = re.search(r"bootstrap:\s*vec!\[(?P<ips>.*?)\]", fields, flags=re.DOTALL)
        if not (name_m and url_m and boot_m):
            raise ValueError(f"failed to parse DohProvider block: {fields.strip()!r}")
        bootstrap = re.findall(r'"([^"]+)"', boot_m.group("ips"))
        for ip_str in bootstrap:
            ipaddress.ip_address(ip_str)
        providers.append(
            {
                "name": name_m.group(1),
                "url": url_m.group(1),
                "bootstrap": bootstrap,
            }
        )
    if not providers:
        raise ValueError("no default DohProvider entries found in src/net/config.rs")
    return providers


def parse_nrpt_agent_hosts(provider_text=None):
    """Extract NRPT_AGENT hostnames directly from src/net/provider.rs."""
    if provider_text is None:
        provider_text = (ROOT / "src/net/provider.rs").read_text(encoding="utf-8")
    consts = dict(
        re.findall(r'pub\s+const\s+([A-Z0-9_]+):\s*&str\s*=\s*"([^"]+)"\s*;', provider_text)
    )
    arr_match = re.search(
        r"pub\s+const\s+NRPT_AGENT:\s*&\[&str\]\s*=\s*&\[(?P<items>.*?)\]\s*;",
        provider_text,
        flags=re.DOTALL,
    )
    if not arr_match:
        raise ValueError("could not find `NRPT_AGENT` in src/net/provider.rs")
    hosts = []
    for raw in arr_match.group("items").split(","):
        token = re.sub(r"//.*", "", raw).strip()
        if not token:
            continue
        if token.startswith('"') and token.endswith('"'):
            hosts.append(token[1:-1])
        elif token in consts:
            hosts.append(consts[token])
        else:
            raise ValueError(f"unresolved NRPT_AGENT token: {token!r}")
    if not hosts:
        raise ValueError("no NRPT_AGENT hosts parsed from src/net/provider.rs")
    return hosts


def parse_google_v4_networks(resolvers_text=None):
    """Extract GOOGLE_V4 prefixes directly from src/net/resolvers.rs."""
    if resolvers_text is None:
        resolvers_text = (ROOT / "src/net/resolvers.rs").read_text(encoding="utf-8")
    arr_match = re.search(
        r"const\s+GOOGLE_V4:\s*&\[\(\[u8;\s*4\],\s*u8\)\]\s*=\s*&\[(?P<items>.*?)\]\s*;",
        resolvers_text,
        flags=re.DOTALL,
    )
    if not arr_match:
        raise ValueError("could not find `GOOGLE_V4` in src/net/resolvers.rs")
    networks = []
    for a, b, c, d, bits in re.findall(
        r"\(\s*\[\s*(\d+)\s*,\s*(\d+)\s*,\s*(\d+)\s*,\s*(\d+)\s*\]\s*,\s*(\d+)\s*\)",
        arr_match.group("items"),
    ):
        networks.append(ipaddress.IPv4Network(f"{a}.{b}.{c}.{d}/{bits}", strict=False))
    if not networks:
        raise ValueError("no GOOGLE_V4 entries parsed from src/net/resolvers.rs")
    return networks


def looks_google_ipv4(ip_str, google_v4):
    addr = ipaddress.IPv4Address(ip_str)
    return any(addr in network for network in google_v4)


def build_dns_a_query(host, txid=0x1234):
    """Encode an RFC 1035 wire-format DNS A (IN) query."""
    labels = [label.encode("ascii") for label in host.rstrip(".").split(".") if label]
    if not labels or any(not (1 <= len(label) <= 63) for label in labels):
        raise ValueError(f"invalid DNS hostname: {host!r}")
    header = struct.pack("!HHHHHH", txid & 0xFFFF, 0x0100, 1, 0, 0, 0)
    qname = b"".join(bytes([len(label)]) + label for label in labels) + b"\x00"
    question = qname + struct.pack("!HH", 1, 1)  # QTYPE=A, QCLASS=IN
    return header + question


def _skip_dns_name(packet, offset):
    jumped = 0
    while offset < len(packet):
        length = packet[offset]
        if length == 0:
            return offset + 1
        if (length & 0xC0) == 0xC0:
            if offset + 1 >= len(packet):
                raise ValueError("truncated DNS compression pointer")
            return offset + 2
        if length > 63:
            raise ValueError(f"invalid DNS label length byte: 0x{length:02x}")
        offset += 1 + length
        jumped += 1
        if jumped > 128:
            raise ValueError("DNS name label limit exceeded")
    raise ValueError("truncated DNS name")


def parse_dns_a_response(packet):
    """Decode IPv4 A records from an RFC 1035 DNS wire response."""
    if len(packet) < 12:
        raise ValueError(f"truncated DNS header ({len(packet)} bytes)")
    _txid, flags, qdcount, ancount, _nscount, _arcount = struct.unpack("!HHHHHH", packet[:12])
    rcode = flags & 0x0F
    if rcode != 0:
        raise ValueError(f"DNS RCODE {rcode}")
    offset = 12
    for _ in range(qdcount):
        offset = _skip_dns_name(packet, offset)
        if offset + 4 > len(packet):
            raise ValueError("truncated DNS question")
        offset += 4
    addrs = []
    for _ in range(ancount):
        offset = _skip_dns_name(packet, offset)
        if offset + 10 > len(packet):
            raise ValueError("truncated DNS answer header")
        rtype, rclass, _ttl, rdlength = struct.unpack("!HHIH", packet[offset : offset + 10])
        offset += 10
        if offset + rdlength > len(packet):
            raise ValueError("truncated DNS answer RDATA")
        rdata = packet[offset : offset + rdlength]
        offset += rdlength
        if rtype == 1 and rclass == 1 and rdlength == 4:
            ip_str = str(ipaddress.IPv4Address(rdata))
            if ip_str not in addrs:
                addrs.append(ip_str)
    return addrs


class _PinnedHTTPSConnection(http.client.HTTPSConnection):
    """HTTPSConnection connecting to an explicit IP while validating TLS SNI/hostname."""

    def __init__(self, connect_host, port, server_hostname, context, timeout):
        super().__init__(connect_host, port=port, timeout=timeout, context=context)
        self._server_hostname = server_hostname

    def connect(self):
        sock = socket.create_connection((self.host, self.port), self.timeout)
        self.sock = self._context.wrap_socket(sock, server_hostname=self._server_hostname)


def resolve_live_ipv4(host, port=443):
    infos = socket.getaddrinfo(host, port, socket.AF_INET, socket.SOCK_STREAM)
    return sorted({info[4][0] for info in infos})


def doh_query_a(url, query_host, *, bootstrap_ips=(), timeout=15):
    """Send an RFC 8484 POST application/dns-message query over stdlib HTTP/1.1 HTTPS."""
    parsed = urllib.parse.urlparse(url)
    hostname = parsed.hostname
    if parsed.scheme != "https" or not hostname:
        raise ValueError(f"invalid DoH URL: {url!r}")
    port = parsed.port or 443
    path = parsed.path or "/dns-query"
    if parsed.query:
        path = f"{path}?{parsed.query}"
    host_header = hostname if port == 443 else f"{hostname}:{port}"
    wire_query = build_dns_a_query(query_host)
    context = ssl.create_default_context()

    targets = list(bootstrap_ips)
    if hostname not in targets:
        targets.append(hostname)
    last_error = None
    for target in targets:
        conn = _PinnedHTTPSConnection(
            target, port, server_hostname=hostname, context=context, timeout=timeout
        )
        try:
            conn.request(
                "POST",
                path,
                body=wire_query,
                headers={
                    "Host": host_header,
                    "Content-Type": "application/dns-message",
                    "Accept": "application/dns-message",
                    "User-Agent": USER_AGENT,
                    "Connection": "close",
                },
            )
            resp = conn.getresponse()
            body = resp.read()
            if resp.status != 200:
                raise ValueError(f"HTTP {resp.status} via {target}")
            return parse_dns_a_response(body)
        except (OSError, http.client.HTTPException, ssl.SSLError, ValueError) as exc:
            last_error = exc
        finally:
            conn.close()
    raise OSError(f"all DoH attempts failed for {url}: {last_error}")


def probe_proxy_tls_http(proxy_ip, sni_host, timeout=10):
    """Verify real TLS certificate validation + HTTP <500 liveness against a proxy IP."""
    context = ssl.create_default_context()
    conn = _PinnedHTTPSConnection(
        proxy_ip, 443, server_hostname=sni_host, context=context, timeout=timeout
    )
    try:
        conn.request(
            "HEAD",
            "/",
            headers={
                "Host": sni_host,
                "User-Agent": USER_AGENT,
                "Connection": "close",
            },
        )
        resp = conn.getresponse()
        resp.read()
        if resp.status >= 500:
            raise ValueError(f"HTTP {resp.status}")
        return resp.status
    finally:
        conn.close()


def _is_valid_substituted_ipv4(ip_str, google_v4):
    addr = ipaddress.IPv4Address(ip_str)
    if (
        addr == ipaddress.IPv4Address("0.0.0.0")
        or addr.is_unspecified
        or addr.is_loopback
        or addr.is_private
        or addr.is_link_local
        or addr.is_multicast
    ):
        return False, "sinkhole_or_non_public"
    if looks_google_ipv4(ip_str, google_v4):
        return False, "google_passthrough"
    return True, "substituted"


def check_doh_provider(
    provider,
    agent_hosts,
    google_v4,
    *,
    resolve_fn=resolve_live_ipv4,
    doh_fn=doh_query_a,
    probe_fn=probe_proxy_tls_http,
):
    """Run bootstrap A-record drift, RFC 8484 substitution, and proxy TLS+HTTP checks."""
    name = provider["name"]
    url = provider["url"]
    configured_v4 = [
        ip for ip in provider["bootstrap"] if isinstance(ipaddress.ip_address(ip), ipaddress.IPv4Address)
    ]
    parsed = urllib.parse.urlparse(url)
    doh_host = parsed.hostname
    doh_port = parsed.port or 443
    results = []

    # 1. Bootstrap A-record drift
    try:
        live_v4 = sorted(set(resolve_fn(doh_host, doh_port)))
    except (OSError, ValueError) as exc:
        results.append(("ERROR", f"ERROR DOH_BOOTSTRAP ({name}): failed to resolve {doh_host}: {exc}"))
    else:
        if not live_v4:
            results.append(("ERROR", f"ERROR DOH_BOOTSTRAP ({name}): no IPv4 A records for {doh_host}"))
        elif set(live_v4) == set(configured_v4):
            results.append(
                ("PASS", f"PASS DOH_BOOTSTRAP ({name}): {doh_host} matches {', '.join(configured_v4)}")
            )
        else:
            results.append(
                (
                    "CHANGED",
                    f"CHANGED DOH_BOOTSTRAP ({name}): configured [{', '.join(configured_v4)}]; "
                    f"live A [{', '.join(live_v4)}]",
                )
            )

    # 2. RFC 8484 substitution of all NRPT_AGENT hosts
    substituted_pairs = []
    sub_issues = []
    for host in agent_hosts:
        try:
            ips = doh_fn(url, host, bootstrap_ips=tuple(configured_v4))
        except (OSError, http.client.HTTPException, ssl.SSLError, ValueError) as exc:
            sub_issues.append(f"{host}: {exc}")
            continue
        if not ips:
            sub_issues.append(f"{host}: no A records")
            continue
        valid_ips = []
        reasons = []
        for ip_str in ips:
            ok, reason = _is_valid_substituted_ipv4(ip_str, google_v4)
            if ok:
                valid_ips.append(ip_str)
            else:
                reasons.append(f"{ip_str} ({reason})")
        if not valid_ips:
            sub_issues.append(f"{host}: {', '.join(reasons)}")
            continue
        for ip_str in valid_ips:
            substituted_pairs.append((host, ip_str))

    if sub_issues:
        results.append(
            ("ERROR", f"ERROR DOH_SUBSTITUTION ({name}): {'; '.join(sub_issues)}")
        )
    else:
        unique_ips = sorted({ip for _, ip in substituted_pairs})
        results.append(
            (
                "PASS",
                f"PASS DOH_SUBSTITUTION ({name}): {len(agent_hosts)}/{len(agent_hosts)} "
                f"NRPT_AGENT substituted -> {', '.join(unique_ips)}",
            )
        )

    # 3. Global TLS+HTTP <500 liveness of returned proxy IPs
    if not substituted_pairs:
        results.append(
            ("ERROR", f"ERROR DOH_PROXY_TLS ({name}): no substituted proxy IPs available to probe")
        )
    else:
        probe_ok = []
        probe_errors = []
        seen_probes = set()
        for host, proxy_ip in substituted_pairs:
            key = (host, proxy_ip)
            if key in seen_probes:
                continue
            seen_probes.add(key)
            try:
                status = probe_fn(proxy_ip, host)
                probe_ok.append(f"{host}@{proxy_ip}=HTTP {status}")
            except (OSError, http.client.HTTPException, ssl.SSLError, ValueError) as exc:
                probe_errors.append(f"{host}@{proxy_ip}: {exc}")
        if probe_errors:
            results.append(("ERROR", f"ERROR DOH_PROXY_TLS ({name}): {'; '.join(probe_errors)}"))
        else:
            results.append(
                (
                    "PASS",
                    f"PASS DOH_PROXY_TLS ({name}): {len(probe_ok)}/{len(probe_ok)} OK "
                    f"({', '.join(probe_ok)})",
                )
            )

    return results


def run_doh_checks(args):
    providers = parse_default_doh_providers()
    agent_hosts = parse_nrpt_agent_hosts()
    google_v4 = parse_google_v4_networks()

    lines = [RU_TSPU_NOTICE]
    changed_lines = []
    error_lines = []
    for provider in providers:
        for status, line in check_doh_provider(provider, agent_hosts, google_v4):
            lines.append(line)
            if status == "CHANGED":
                changed_lines.append(line)
            elif status == "ERROR":
                error_lines.append(line)

    report = "\n".join(lines)
    print(report)
    if args.json_out:
        args.json_out.parent.mkdir(parents=True, exist_ok=True)
        payload = {
            "mode": "check_doh",
            "has_changes": bool(changed_lines),
            "has_errors": bool(error_lines),
            "changed": changed_lines,
            "errors": error_lines,
            "lines": lines,
            "report": report,
        }
        args.json_out.write_text(json.dumps(payload, indent=2) + "\n", encoding="utf-8")
    if summary := os.environ.get("GITHUB_STEP_SUMMARY"):
        with Path(summary).open("a", encoding="utf-8") as output:
            output.write(f"### Default DoH provider health\n\n```text\n{report}\n```\n")
    return int(bool(changed_lines or error_lines))


def run_self_test():
    """Offline unit self-test for OpenVSX/Marketplace parsers and drift classification."""
    pins = json.loads((ROOT / "tests/upstream-versions.json").read_text(encoding="utf-8"))
    ext_pin = pins["current"]["vscode_extension"]
    assert ext_pin["id"] == "google.google-antigravity"
    assert SEMVER_RE.fullmatch(ext_pin["version"])

    assert parse_openvsx_version(json.dumps({"version": "1.13.0"})) == "1.13.0"
    try:
        parse_openvsx_version(json.dumps({"error": "Extension not found"}))
    except ValueError:
        pass
    else:
        raise AssertionError("expected ValueError on OpenVSX error payload")

    mp_payload = json.dumps(
        {
            "results": [
                {
                    "extensions": [
                        {
                            "publisher": {"publisherName": "Google"},
                            "extensionName": "google-antigravity",
                            "versions": [{"version": "1.14.0"}],
                        }
                    ]
                }
            ]
        }
    )
    assert parse_marketplace_version(mp_payload, "google.google-antigravity") == "1.14.0"

    pin = {"id": "google.google-antigravity", "version": "1.13.0", "sources": ["openvsx", "marketplace"]}

    status, line = check_vscode_extension(
        pin,
        fetchers={"openvsx": lambda _: "1.13.0", "marketplace": lambda _: "1.13.0"},
    )
    assert status == "PASS" and line.startswith("PASS "), (status, line)

    status, line = check_vscode_extension(
        pin,
        fetchers={"openvsx": lambda _: "1.13.0", "marketplace": lambda _: "1.14.0"},
    )
    assert status == "CHANGED" and "1.14.0" in line, (status, line)

    def boom(_):
        raise OSError("temporary 503")

    status, line = check_vscode_extension(
        pin,
        fetchers={"openvsx": boom, "marketplace": lambda _: "1.13.0"},
    )
    assert status == "PASS" and "openvsx=unavailable" in line, (status, line)

    status, line = check_vscode_extension(
        pin,
        fetchers={"openvsx": boom, "marketplace": lambda _: "1.15.0"},
    )
    assert status == "CHANGED" and "1.15.0" in line, (status, line)

    status, line = check_vscode_extension(
        pin,
        fetchers={"openvsx": boom, "marketplace": boom},
    )
    assert status == "ERROR" and line.startswith("ERROR "), (status, line)

    # Offline self-test for DoH config/provider/GOOGLE_V4 parsing, DNS wire codec, and checks.
    providers = parse_default_doh_providers()
    assert [p["name"] for p in providers] == ["pereval.top", "magicdns.ru"], providers
    assert providers[0]["bootstrap"] == ["153.80.200.170"], providers
    assert providers[1]["bootstrap"] == ["217.144.190.216", "109.120.187.249"], providers

    agent_hosts = parse_nrpt_agent_hosts()
    assert len(agent_hosts) == 4 and "daily-cloudcode-pa.googleapis.com" in agent_hosts, agent_hosts
    google_v4 = parse_google_v4_networks()
    assert looks_google_ipv4("142.250.74.46", google_v4)
    assert not looks_google_ipv4("144.31.159.147", google_v4)

    query = build_dns_a_query("aicode.googleapis.com", txid=0xBEEF)
    assert query[:2] == b"\xbe\xef"
    # Synthetic response with DNS compression pointer (0xC00C) and A=144.31.159.147.
    q_section = query[12:]
    answer = b"\xc0\x0c" + struct.pack("!HHIH", 1, 1, 60, 4) + bytes([144, 31, 159, 147])
    response = struct.pack("!HHHHHH", 0xBEEF, 0x8180, 1, 1, 0, 0) + q_section + answer
    assert parse_dns_a_response(response) == ["144.31.159.147"]

    ok_results = check_doh_provider(
        providers[0],
        agent_hosts,
        google_v4,
        resolve_fn=lambda _h, _p: ["153.80.200.170"],
        doh_fn=lambda _u, _q, **_kw: ["144.31.159.147"],
        probe_fn=lambda _ip, _sni: 404,
    )
    assert [s for s, _ in ok_results] == ["PASS", "PASS", "PASS"], ok_results

    drift_results = check_doh_provider(
        providers[0],
        agent_hosts,
        google_v4,
        resolve_fn=lambda _h, _p: ["198.51.100.9"],
        doh_fn=lambda _u, _q, **_kw: ["0.0.0.0"],
        probe_fn=lambda _ip, _sni: 200,
    )
    assert [s for s, _ in drift_results] == ["CHANGED", "ERROR", "ERROR"], drift_results

    passthrough_results = check_doh_provider(
        providers[0],
        agent_hosts,
        google_v4,
        resolve_fn=lambda _h, _p: ["153.80.200.170"],
        doh_fn=lambda _u, _q, **_kw: ["142.250.74.46"],
        probe_fn=lambda _ip, _sni: 200,
    )
    assert [s for s, _ in passthrough_results] == ["PASS", "ERROR", "ERROR"], passthrough_results

    print(
        "PASS: verify_upstream_versions self-test "
        "(OpenVSX/Marketplace + DoH config/wire/drift checks)"
    )


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "--json-out",
        type=Path,
        help="Write a structured JSON summary report to this path",
    )
    parser.add_argument(
        "--self-test",
        action="store_true",
        help="Run offline unit tests for version parsers and drift detection",
    )
    parser.add_argument(
        "--check-doh",
        action="store_true",
        help="Run live DoH bootstrap drift, RFC 8484 substitution, and proxy TLS+HTTP checks for default providers in src/net/config.rs",
    )
    args = parser.parse_args()
    if args.self_test:
        run_self_test()
        return 0
    if args.check_doh:
        return run_doh_checks(args)

    pins = json.loads((ROOT / "tests/upstream-versions.json").read_text(encoding="utf-8"))
    current = pins["current"]
    lines = []
    changed_lines = []
    error_lines = []

    try:
        page = read(pins["source"])
    except (OSError, ValueError) as error:
        line = f"ERROR App/IDE download page: {error}"
        lines.append(line)
        error_lines.append(line)
    else:
        for product, fragment in (("app", "antigravity-hub"), ("ide", "antigravity/stable")):
            versions = set(re.findall(re.escape(fragment) + r"/(\d+\.\d+\.\d+)-", page))
            pin = current[product]
            expected = pin["version"]
            published = ", ".join(sorted(versions)) or "no versions found"
            matched = versions == {expected} and pin["url"] in page
            result = "PASS" if matched else "CHANGED" if versions else "ERROR"
            artifact = "" if pin["url"] in page else "; pinned Linux x64 download absent"
            line = f"{result} {product.upper()}: pinned {expected}; published {published}{artifact}"
            lines.append(line)
            if result == "CHANGED":
                changed_lines.append(line)
            elif result == "ERROR":
                error_lines.append(line)

    for platform, expected in current["cli"].items():
        try:
            actual = json.loads(read(f"{CLI_MANIFESTS}{platform}.json"))
            if not isinstance(actual, dict) or not all(isinstance(actual.get(key), str) for key in CLI_FIELDS):
                raise ValueError("missing version, URL or SHA-512")
        except (OSError, ValueError) as error:
            line = f"ERROR CLI {platform}: {error}"
            lines.append(line)
            error_lines.append(line)
            continue
        changed = [key for key in CLI_FIELDS if actual[key] != expected[key]]
        if changed:
            line = (
                f"CHANGED CLI {platform}: pinned {expected['version']}; "
                f"published {actual['version']}; changed {', '.join(changed)}"
            )
            lines.append(line)
            changed_lines.append(line)
        else:
            lines.append(f"PASS CLI {platform}: {actual['version']}")

    if "vscode_extension" in current:
        status, line = check_vscode_extension(current["vscode_extension"])
        lines.append(line)
        if status == "CHANGED":
            changed_lines.append(line)
        elif status == "ERROR":
            error_lines.append(line)

    report = "\n".join(lines)
    print(report)
    if args.json_out:
        args.json_out.parent.mkdir(parents=True, exist_ok=True)
        payload = {
            "has_changes": bool(changed_lines),
            "has_errors": bool(error_lines),
            "changed": changed_lines,
            "errors": error_lines,
            "lines": lines,
            "report": report,
        }
        args.json_out.write_text(json.dumps(payload, indent=2) + "\n", encoding="utf-8")
    if summary := os.environ.get("GITHUB_STEP_SUMMARY"):
        with Path(summary).open("a", encoding="utf-8") as output:
            output.write(f"### Published Antigravity versions\n\n```text\n{report}\n```\n")
    return int(bool(changed_lines or error_lines))


if __name__ == "__main__":
    raise SystemExit(main())

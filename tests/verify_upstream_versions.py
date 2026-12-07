"""Report changes to Google's published versions, CLI checksums, and VS Code extension."""

import argparse
import json
import os
from pathlib import Path
import re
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

    print("PASS: verify_upstream_versions self-test (OpenVSX/Marketplace parsing and drift detection)")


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
    args = parser.parse_args()
    if args.self_test:
        run_self_test()
        return 0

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

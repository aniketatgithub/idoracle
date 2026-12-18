"""IDORacle CLI.

  idoracle demo                      zero-setup proof against the bundled
                                     deliberately-vulnerable app
  idoracle scan --base-url URL --openapi spec.json \
      --alice-token T1 --bob-token T2 [--writes] [--json out.json]
                                     [--sarif out.sarif]

Exit codes (CI gate): 0 = no confirmed findings, 1 = confirmed cross-user
leak found, 2 = usage/setup error.

Authorized testing only: run this against APIs you own or are explicitly
permitted to test, with disposable test accounts.
"""
from __future__ import annotations

import argparse
import json
import sys
import urllib.request

from . import __version__
from .core import Identity, ScanResult, scan
from .demo_app import OPENAPI, serve


def _report(result: ScanResult, base_url: str, tokens: dict) -> None:
    print(f"tested {result.tested} cross-user replays, "
          f"{result.requests} requests, {result.seconds:.2f}s")
    if not result.findings:
        print("OK: no confirmed cross-user leaks. "
              "Every canary stayed with its owner.")
        return
    for f in result.findings:
        print(f"\nCONFIRMED BOLA: {f.operation} as {f.attacker} "
              f"(HTTP {f.status}) leaked Alice's canary {f.canary}")
        print(f"minimal repro ({len(f.repro)} requests, "
              f"shrunk from {f.shrunk_from}):")
        print(f.curl_repro(base_url, tokens))
    print(f"\n{len(result.findings)} confirmed finding(s). "
          "Each one is proof, not a guess: the attacker's response "
          "contained the owner's unique canary.")


def _sarif(result: ScanResult) -> dict:
    return {
        "version": "2.1.0",
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "runs": [{
            "tool": {"driver": {"name": "IDORacle", "version": __version__,
                                "rules": [{"id": "bola-canary-confirmed",
                                           "name": "CanaryConfirmedBOLA",
                                           "shortDescription": {"text":
                                               "Cross-user object access "
                                               "confirmed by canary leak"}}]}},
            "results": [{
                "ruleId": "bola-canary-confirmed",
                "level": "error",
                "message": {"text": f"{f.operation} as {f.attacker} leaked "
                                    f"the owner's canary {f.canary}"},
                "locations": [{"physicalLocation": {"artifactLocation":
                                {"uri": f.operation.split(" ", 1)[1]}}}],
            } for f in result.findings],
        }],
    }


def _load_spec(source: str) -> dict:
    if source.startswith("http://") or source.startswith("https://"):
        with urllib.request.urlopen(source, timeout=10) as resp:
            return json.loads(resp.read())
    with open(source) as fh:
        return json.load(fh)


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(prog="idoracle", description=__doc__)
    parser.add_argument("--version", action="version",
                        version=f"idoracle {__version__}")
    sub = parser.add_subparsers(dest="cmd", required=True)

    demo = sub.add_parser("demo", help="zero-setup demo vs bundled vulnerable app")
    demo.add_argument("--writes", action="store_true",
                      help="also test write operations (PATCH/DELETE/share)")

    sc = sub.add_parser("scan", help="scan your own API")
    sc.add_argument("--base-url", required=True)
    sc.add_argument("--openapi", required=True,
                    help="OpenAPI JSON file path or URL")
    sc.add_argument("--alice-token", required=True, help="victim account token")
    sc.add_argument("--bob-token", required=True, help="attacker account token")
    sc.add_argument("--writes", action="store_true",
                    help="also test write operations (opt-in: mutates data)")
    sc.add_argument("--no-anon", action="store_true",
                    help="skip unauthenticated replay")
    sc.add_argument("--json", help="write findings JSON to this path")
    sc.add_argument("--sarif", help="write SARIF report to this path")

    args = parser.parse_args(argv)

    if args.cmd == "demo":
        server, base_url = serve()
        print(f"demo target: {base_url} (bundled deliberately-vulnerable app)")
        print("Alice plants canaries. Bob and anonymous replay her access.\n")
        try:
            result = scan(base_url, OPENAPI,
                          Identity("alice", "alice-token"),
                          Identity("bob", "bob-token"),
                          allow_writes=args.writes)
        finally:
            server.shutdown()
        _report(result, base_url,
                {"alice": "alice-token", "bob": "bob-token"})
        return 1 if result.findings else 0

    try:
        spec = _load_spec(args.openapi)
    except Exception as e:  # setup error, fail loudly
        print(f"error: cannot load OpenAPI spec: {e}", file=sys.stderr)
        return 2
    result = scan(args.base_url, spec,
                  Identity("alice", args.alice_token),
                  Identity("bob", args.bob_token),
                  allow_writes=args.writes,
                  include_anon=not args.no_anon)
    _report(result, args.base_url,
            {"alice": args.alice_token, "bob": args.bob_token})
    if args.json:
        with open(args.json, "w") as fh:
            json.dump([{"operation": f.operation, "attacker": f.attacker,
                        "canary": f.canary, "status": f.status,
                        "repro_requests": len(f.repro)}
                       for f in result.findings], fh, indent=2)
    if args.sarif:
        with open(args.sarif, "w") as fh:
            json.dump(_sarif(result), fh, indent=2)
    return 1 if result.findings else 0


if __name__ == "__main__":
    raise SystemExit(main())

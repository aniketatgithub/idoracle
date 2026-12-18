"""Honest benchmark: seeded-vuln corpus in the bundled demo app.

Ground truth (demo_app.py): 4 vulnerable operations (GET invoice, export,
pdf, PATCH invoice) and 3 safe consumer operations (DELETE, share,
GET note), each replayed as Bob and anonymous.

Reports confirmed precision/recall, false positives on the fixed control
app, repro length, runtime, and compares against an Autorize-style
heuristic (flag any cross-user 2xx) on the same corpus.
Run: python3 bench.py
"""
from idoracle.core import Identity, scan
from idoracle.demo_app import OPENAPI, serve

ALICE, BOB = Identity("alice", "alice-token"), Identity("bob", "bob-token")
# (operation, attacker) pairs that truly leak in vulnerable mode, writes on
TRUTH = {
    ("GET /invoices/{invoiceId}", "bob"),
    ("GET /invoices/{invoiceId}/export", "bob"),
    ("GET /invoices/{invoiceId}/pdf", "bob"),
    ("GET /invoices/{invoiceId}/pdf", "anonymous"),
    ("PATCH /invoices/{invoiceId}", "bob"),
}


def run(fixed):
    server, base = serve(fixed=fixed)
    try:
        return scan(base, OPENAPI, ALICE, BOB, allow_writes=True)
    finally:
        server.shutdown()


def main():
    vuln = run(fixed=False)
    found = {(f.operation, f.attacker) for f in vuln.findings}
    tp, fp, fn = len(found & TRUTH), len(found - TRUTH), len(TRUTH - found)
    fixed = run(fixed=True)
    print(f"vulnerable app: {vuln.tested} cross-user replays, "
          f"{vuln.requests} requests, {vuln.seconds:.2f}s")
    print(f"confirmed findings: {len(found)}  TP={tp} FP={fp} FN={fn}")
    print(f"precision {tp}/{tp+fp}  recall {tp}/{tp+fn}")
    print(f"repro length: {sorted(len(f.repro) for f in vuln.findings)} requests "
          f"(shrunk from {vuln.findings[0].shrunk_from})")
    print(f"heuristic baseline (cross-user 2xx flags, Autorize-style): "
          f"{vuln.heuristic_flags} flags for {len(TRUTH)} true leaks")
    print(f"fixed control app: {len(fixed.findings)} confirmed findings "
          f"in {fixed.tested} replays, {fixed.seconds:.2f}s")


if __name__ == "__main__":
    main()

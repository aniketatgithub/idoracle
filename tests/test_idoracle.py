import unittest

from idoracle.core import (Identity, Step, ddmin, new_canary, parse_openapi,
                           producer_consumer_graph, scan)
from idoracle.demo_app import OPENAPI, serve
from idoracle.cli import main

ALICE = Identity("alice", "alice-token")
BOB = Identity("bob", "bob-token")


class TestGraph(unittest.TestCase):
    def test_producer_consumer_edges(self):
        ops = parse_openapi(OPENAPI)
        producers, consumers, edges = producer_consumer_graph(ops)
        self.assertEqual({p.path for p in producers}, {"/invoices", "/notes"})
        # every consumer pairs only with its own resource producer
        for p, c in edges:
            self.assertEqual(p.resource, c.resource)
        self.assertTrue(any(c.path.endswith("/export") for _, c in edges))

    def test_canary_unique(self):
        self.assertNotEqual(new_canary(), new_canary())
        self.assertTrue(new_canary().startswith("idoracle-canary-"))


class TestDdmin(unittest.TestCase):
    def test_shrinks_to_essentials(self):
        steps = [Step(str(i), "get", "/", "alice") for i in range(6)]
        # leak reproduces iff steps 0 and 5 present
        out = ddmin(steps, lambda seq: "0" in [s.label for s in seq])
        self.assertEqual([s.label for s in out], ["0", "5"])


class TestScanDemo(unittest.TestCase):
    def setUp(self):
        self.server, self.base = serve()
        self.addCleanup(self.server.shutdown)

    def test_confirms_planted_bola_read_only(self):
        r = scan(self.base, OPENAPI, ALICE, BOB)
        ops = {(f.operation, f.attacker) for f in r.findings}
        self.assertIn(("GET /invoices/{invoiceId}", "bob"), ops)
        self.assertIn(("GET /invoices/{invoiceId}/export", "bob"), ops)
        self.assertIn(("GET /invoices/{invoiceId}/pdf", "anonymous"), ops)
        # safe endpoint must never confirm
        self.assertFalse(any("notes" in f.operation for f in r.findings))
        # anonymous cannot read the authed endpoints
        self.assertNotIn(("GET /invoices/{invoiceId}", "anonymous"), ops)
        for f in r.findings:
            self.assertLessEqual(len(f.repro), 3)
            self.assertIn(f.canary, f.curl_repro(self.base, {}))

    def test_writes_opt_in(self):
        r = scan(self.base, OPENAPI, ALICE, BOB, allow_writes=True)
        ops = {(f.operation, f.attacker) for f in r.findings}
        self.assertIn(("PATCH /invoices/{invoiceId}", "bob"), ops)
        # owner-checked writes stay clean
        self.assertFalse(any(f.operation.startswith("DELETE")
                             for f in r.findings))
        self.assertFalse(any("share" in f.operation for f in r.findings))


class TestFixedControl(unittest.TestCase):
    def test_zero_findings_on_fixed_app(self):
        server, base = serve(fixed=True)
        self.addCleanup(server.shutdown)
        r = scan(base, OPENAPI, ALICE, BOB, allow_writes=True)
        self.assertEqual(r.findings, [])


class TestCli(unittest.TestCase):
    def test_demo_exit_code_is_ci_gate(self):
        self.assertEqual(main(["demo"]), 1)  # findings -> gate fails


if __name__ == "__main__":
    unittest.main()

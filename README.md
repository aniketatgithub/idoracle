# IDORacle

**Replay Alice as Bob. Prove he can read Alice's invoice.**

IDORacle hunts broken access control (BOLA/IDOR, OWASP API1:2023) in your
own API and only reports findings it can *prove*: it plants a unique canary
string in Alice's objects, replays her access as Bob and as anonymous, and
confirms a finding only when the attacker's response contains Alice's
canary. No status-code guessing, no "maybe" findings. Every confirmed
finding ships with a minimal curl repro, shrunk automatically.

![demo](docs/demo.gif)

## Zero-setup demo

```bash
git clone https://github.com/aniketatgithub/idoracle
cd idoracle
python3 -m idoracle demo
```

That runs against the bundled deliberately-vulnerable demo app and prints
4 confirmed findings with 2-request repros. Exit code 1, because the CI
gate just caught real leaks. Add `--writes` to also test PATCH/DELETE/share
(5 findings).

## Scan your own API

You need two disposable test accounts and your OpenAPI JSON:

```bash
python3 -m idoracle scan \
  --base-url http://localhost:8000 \
  --openapi http://localhost:8000/openapi.json \
  --alice-token "$ALICE_TOKEN" \
  --bob-token "$BOB_TOKEN" \
  --json findings.json --sarif findings.sarif
```

Exit codes: `0` clean, `1` confirmed cross-user leak (fail your CI),
`2` setup error. Read-only by default; write operations are opt-in with
`--writes` because they mutate data.

**Authorized testing only.** Run IDORacle against APIs you own or are
explicitly permitted to test, with disposable test tenants. It creates
objects containing canary strings in the victim account.

## How it works

Four published ideas, combined:

1. **Stateful sequences** (RESTler, Atlidakis et al., ICSE 2019): the
   OpenAPI producer-consumer graph says which POST creates an id and which
   operations consume it, so sequences are create-then-attack, not blind
   id guessing.
2. **Metamorphic oracle** (Chen et al., 1998): the property under test is
   a relation. Same object, different principal, must be denied or
   disjoint.
3. **Differential replay** (McKeeman, 1998): Alice's access replayed as
   Bob and anonymous; what each principal can see is compared.
4. **ddmin shrinking** (Zeller & Hildebrandt, IEEE TSE 2002): each failing
   sequence is shrunk to a minimal repro you can paste into a bug report.

The novel layer is the **canary oracle**: confirmation requires the
owner's unique random canary in the attacker's response. A 200 that leaks
no owner data is not a finding.

## Measured results (bundled corpus, `python3 bench.py`)

Seeded corpus: 4 vulnerable operations, 4 safe consumer operations, each
replayed as Bob and anonymous, writes on.

| Metric | Result |
|---|---|
| Cross-user replays | 16 |
| Confirmed findings | 5 (TP=5, FP=0, FN=0) |
| Precision / recall on corpus | 5/5, 5/5 |
| Repro length after shrinking | 2 requests (from 4) |
| Fixed control app | 0 findings in 16 replays |
| Runtime | 0.12s vulnerable, 0.11s fixed |
| Heuristic baseline (flag any cross-user 2xx, Autorize-style) | 6 flags for 5 true leaks |

Honest scope: the corpus is small and ours. The heuristic baseline's extra
flag is an endpoint that returns 200 with no owner data, exactly the noise
the canary oracle removes by construction. Bigger public corpora are on
the roadmap; numbers will be updated as they are measured, never before.

## Why not Autorize / Schemathesis / RESTler?

Autorize is a manual Burp extension with heuristic verdicts. Schemathesis
fuzzes schemas but has no authorization oracle. RESTler oracles on 500s.
IDORacle is a CLI/CI gate whose verdict is a proof: the canary either
crossed the user boundary or it did not.

## Roadmap

- HAR import (record Alice in your browser, replay as Bob)
- List/filter/pagination leak sequences
- GitHub Action wrapper + SARIF upload example
- Larger seeded corpus and public demo-app benchmarks (own-deployed only)

## Papers

- Atlidakis et al., "RESTler: Stateful REST API Fuzzing", ICSE 2019.
  DOI 10.1109/ICSE.2019.00083
- Chen et al., "Metamorphic Testing", HKUST-CS98-01, 1998
  (arXiv:2002.12543)
- McKeeman, "Differential Testing for Software", Digital Technical
  Journal, 1998
- Zeller & Hildebrandt, "Simplifying and Isolating Failure-Inducing
  Input", IEEE TSE 28(2), 2002

## License

MIT. The bundled demo app is deliberately vulnerable; never deploy it.

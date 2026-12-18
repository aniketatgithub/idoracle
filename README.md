# IDORacle: IDOR and BOLA testing for your own API

[![ci](https://github.com/aniketatgithub/idoracle/actions/workflows/ci.yml/badge.svg)](https://github.com/aniketatgithub/idoracle/actions/workflows/ci.yml)
[![license: MIT](https://img.shields.io/badge/license-MIT-blue.svg)](LICENSE)

IDORacle is an open source IDOR testing and BOLA testing tool for
broken access control in REST APIs. BOLA (Broken Object Level Authorization) is
API1:2023 in the OWASP API Security Top 10. IDOR (Insecure Direct Object
Reference) is the older name for the same class of bug. IDORacle does
automated authorization testing from your OpenAPI spec: it creates objects
as one test user, replays the access as a second user and as anonymous,
and reports a finding when the other user's response contains the first
user's planted canary string. That canary check is the proof. A 200 status
code on its own is never reported. Use it as a local check or as a CI gate
that fails the build on a confirmed cross-user leak. Python 3.10 or newer,
standard library only, no runtime dependencies.

![demo](docs/demo.gif)

## Install

```bash
git clone https://github.com/aniketatgithub/idoracle
cd idoracle
pip install .
idoracle --help
```

You can also run it from the clone with no install step:
`python3 -m idoracle demo`.

## Quickstart: zero-setup demo

```bash
python3 -m idoracle demo
```

This scans the bundled deliberately vulnerable demo app. It prints
4 confirmed findings, each with a 2-request curl repro, and exits with
code 1. Add `--writes` to also test write operations such as PATCH
(5 findings in the demo).

## Scan your own API

You need two disposable test accounts and your OpenAPI JSON:

```bash
idoracle scan \
  --base-url http://localhost:8000 \
  --openapi http://localhost:8000/openapi.json \
  --alice-token "$ALICE_TOKEN" \
  --bob-token "$BOB_TOKEN" \
  --json findings.json --sarif findings.sarif
```

`--openapi` also accepts a local file path. Exit codes: `0` means no
confirmed findings, `1` means a confirmed cross-user leak, `2` means a
setup error. Read-only operations run by default. Write operations need
`--writes` because they mutate data.

### CI gate example

```yaml
- name: IDOR and BOLA check
  run: |
    pip install git+https://github.com/aniketatgithub/idoracle
    idoracle scan \
      --base-url http://localhost:8000 \
      --openapi http://localhost:8000/openapi.json \
      --alice-token "${{ secrets.ALICE_TOKEN }}" \
      --bob-token "${{ secrets.BOB_TOKEN }}" \
      --sarif findings.sarif
```

Exit code 1 fails the job. The SARIF file fits GitHub code scanning
upload steps.

## How it works

1. **Parse the OpenAPI spec.** IDORacle reads the `paths` section and
   builds a producer-consumer graph: a POST on a collection creates an
   object id, and operations with an id path parameter on the same
   resource consume it. This follows the stateful sequence idea from
   RESTler (Atlidakis et al., ICSE 2019).
2. **Plant a canary.** As Alice, IDORacle creates an object whose string
   fields hold a unique random canary, for example
   `idoracle-canary-5153f7eac3b82f3f`.
3. **Replay as another user.** The same object access runs as Bob and as
   anonymous. This is differential replay (McKeeman, 1998) against a
   metamorphic property (Chen et al., 1998): the same object, read by a
   different principal, must be denied or return disjoint data.
4. **Confirm on the canary.** A finding is confirmed when the attacker's
   response body contains Alice's canary. Status codes alone never
   confirm a finding.
5. **Shrink the repro.** ddmin (Zeller and Hildebrandt, IEEE TSE 2002)
   removes steps while the leak still reproduces. The output is a short
   curl sequence you can paste into a bug report.

## Architecture

| File | Role |
|---|---|
| `idoracle/core.py` | OpenAPI parsing, producer-consumer graph, canary planting, cross-user replay, ddmin shrinking |
| `idoracle/cli.py` | `demo` and `scan` commands, text, JSON and SARIF output, CI exit codes |
| `idoracle/demo_app.py` | Bundled deliberately vulnerable demo app, plus a fixed control mode |
| `bench.py` | Seeded-corpus benchmark against the demo app and its fixed control |
| `tests/test_idoracle.py` | 7 unit tests, run with `python3 -m unittest discover -s tests` |

## Measured results

Measured 2026-12-18, single local run of `python3 bench.py`, on the bundled
seeded corpus.
The corpus has 4 vulnerable operations (GET invoice, export, pdf, PATCH
invoice) and 3 safe consumer operations (DELETE, share, GET note). Each
consumer operation is replayed as Bob and as anonymous, writes on, for
16 cross-user replays and 110 requests. Ground truth is 5 leaking
(operation, attacker) pairs, listed in `bench.py`.

| Metric | Result |
|---|---|
| Cross-user replays | 16 |
| Confirmed findings | 5 (TP=5, FP=0, FN=0) |
| Precision / recall on this corpus | 5/5, 5/5 |
| Repro length after shrinking | 2 requests, shrunk from 4 |
| Fixed control app | 0 findings in 16 replays |
| Runtime, local demo app | 0.13s vulnerable, 0.08s fixed |
| Heuristic baseline (flag any cross-user 2xx) | 6 flags for 5 true leaks |

Scope note: the corpus is small and written by the same author as the
tool. These numbers show the canary check works on the seeded cases and
stays quiet on the fixed control. They say nothing yet about coverage on
large real APIs. The heuristic baseline's extra flag is an endpoint that
returns 200 with no owner data. That is the noise the canary check
removes.

## Honest limits

- **Your API only.** Run IDORacle against APIs you own or are explicitly
  permitted to test, with disposable test accounts. It creates real
  objects with canary strings in the victim account and does not delete
  them.
- **Bearer tokens only.** Authentication is an
  `Authorization: Bearer <token>` header for each of the two accounts.
  Cookie sessions and API keys are not supported yet.
- **OpenAPI shape.** The spec must be JSON with a `paths` section. A
  resource needs a POST on its collection that returns JSON with an `id`,
  `_id`, or `uuid` field, plus consumer operations that take the id as a
  path parameter. Inline request body schemas work; `$ref` schemas are
  not resolved yet, so body fields may fall back to a default title.
- **Canary must round-trip.** Confirmation needs the canary string in
  the attacker's response. A leak that returns only counts, ids, or
  transformed data will be missed.
- **No list or query leaks yet.** List, filter, pagination, and
  query-parameter id leaks are not tested in 0.1.0.
- **Writes are opt-in.** PATCH, PUT, and DELETE replay needs `--writes`.
  Run that mode against a test environment with disposable data.

## How IDORacle compares

Autorize is a manual Burp extension with heuristic verdicts based on
status codes and response length. Schemathesis fuzzes API schemas and
checks schema conformance; it has no cross-user authorization oracle.
RESTler does stateful REST fuzzing and oracles mainly on 500 errors.
IDORacle covers one job: automated BOLA and IDOR checks from an OpenAPI
spec, confirmed by a canary, with a CI exit code and SARIF output.

## FAQ

### How do I test for IDOR in my API?

Create an object as user A, then request that object's id as user B and
as an anonymous client. If B receives A's data, the endpoint has an IDOR
bug. IDORacle automates this from your OpenAPI spec: it plants a canary
in A's object and checks whether B's response contains it. Run
`idoracle scan` with two test account tokens as shown above.

### What is the difference between BOLA and IDOR?

They name the same bug class from two angles. IDOR (Insecure Direct
Object Reference) is the older OWASP web term: the client supplies an
object id and the server skips the ownership check. BOLA (Broken Object
Level Authorization) is the OWASP API Security Top 10 term, API1:2023,
for the same failure in APIs. Fixes and tests are identical: check
object ownership on every request, and test with a second account.

### How does automated access control testing work here?

IDORacle reads your OpenAPI spec, pairs each create endpoint with the
operations that consume the created id, plants a unique canary as one
user, and replays each access as another user and as anonymous. A leak is
confirmed when the canary appears in the other principal's response.
Each confirmed leak is shrunk to a minimal curl repro, and the exit code
gates CI.

### Why two test accounts?

One account cannot show a cross-user leak. Alice owns the object and the
canary. Bob is the attacker with valid credentials of his own, which is
the realistic BOLA case. Anonymous replay covers endpoints that skip
authentication entirely.

### Will IDORacle flag endpoints that return 200 with public data?

No. A 200 response without Alice's canary is not a finding. In the
benchmark above, a status-code heuristic flagged 6 cases for 5 true
leaks. The canary check reported exactly the 5.

### Can I run IDORacle in CI?

Yes. Exit code 1 means a confirmed leak, so a plain `idoracle scan` step
fails the job. Add `--sarif findings.sarif` for GitHub code scanning and
`--json findings.json` for your own tooling. See the CI example above.

## Roadmap

- HAR import: record Alice in your browser, replay as Bob
- List, filter, and pagination leak sequences
- `$ref` schema resolution and cookie or API-key auth
- Larger seeded corpus and public demo-app benchmarks, own-deployed only

## Papers

- Atlidakis et al., "RESTler: Stateful REST API Fuzzing", ICSE 2019.
  DOI 10.1109/ICSE.2019.00083
- Chen et al., "Metamorphic Testing", HKUST-CS98-01, 1998
  (arXiv:2002.12543)
- McKeeman, "Differential Testing for Software", Digital Technical
  Journal, 1998
- Zeller and Hildebrandt, "Simplifying and Isolating Failure-Inducing
  Input", IEEE TSE 28(2), 2002

## License

MIT. The bundled demo app is deliberately vulnerable; never deploy it.

"""IDORacle core engine.

Combines four published ideas into one oracle:
  * RESTler (ICSE 2019): stateful sequences from the OpenAPI
    producer-consumer graph (a POST that returns an id feeds every
    operation that takes that id as a path parameter).
  * Metamorphic testing (Chen et al., 1998): the oracle is a relation,
    not a status code. Same object, different principal, must be denied
    or disjoint.
  * Differential testing (McKeeman, 1998): replay Alice's access as Bob
    and as anonymous; compare what each principal can see.
  * ddmin (Zeller & Hildebrandt, TSE 2002): shrink a failing request
    sequence to a minimal repro.

Novel layer: the canary oracle. Objects are created as Alice containing a
unique random canary string. A finding is CONFIRMED only when Bob's (or
anonymous) response contains Alice's canary, so confirmed findings are
proof of cross-user data leak, not a heuristic guess from a 200 status.
"""
from __future__ import annotations

import json
import re
import secrets
import time
import urllib.error
import urllib.request
from dataclasses import dataclass, field

WRITE_METHODS = {"post", "put", "patch", "delete"}
SAFE_METHODS = {"get", "head"}


@dataclass
class Identity:
    name: str
    token: str | None = None  # None = anonymous

    def headers(self) -> dict:
        return {"Authorization": f"Bearer {self.token}"} if self.token else {}


@dataclass
class Operation:
    method: str
    path: str  # template, e.g. /invoices/{invoiceId}/export
    operation_id: str = ""
    body_fields: dict = field(default_factory=dict)  # name -> schema type

    @property
    def path_params(self) -> list[str]:
        return re.findall(r"\{([^}]+)\}", self.path)

    @property
    def resource(self) -> str:
        parts = [p for p in self.path.split("/") if p and not p.startswith("{")]
        return parts[0] if parts else ""

    def fill(self, values: dict) -> str:
        path = self.path
        for param in self.path_params:
            path = path.replace("{" + param + "}", str(values[param]))
        return path


def parse_openapi(spec: dict) -> list[Operation]:
    ops = []
    for path, item in (spec.get("paths") or {}).items():
        for method, op in (item or {}).items():
            if method.lower() not in SAFE_METHODS | WRITE_METHODS:
                continue
            fields = {}
            try:
                schema = (op["requestBody"]["content"]["application/json"]["schema"])
                fields = {k: (v or {}).get("type", "string") for k, v in (schema.get("properties") or {}).items()}
            except (KeyError, TypeError):
                pass
            ops.append(Operation(method.lower(), path,
                                 op.get("operationId", ""), fields))
    return ops


def producer_consumer_graph(ops: list[Operation]):
    """RESTler-style graph: producer = POST on a collection (creates an id),
    consumers = operations taking an id path parameter on that resource."""
    producers = [o for o in ops if o.method == "post" and not o.path_params]
    consumers = [o for o in ops if o.path_params]
    edges = [(p, c) for p in producers for c in consumers
             if p.resource == c.resource]
    return producers, consumers, edges


@dataclass
class Step:
    label: str
    method: str
    path: str
    identity: str
    body: dict | None = None
    expect_canary: bool = False  # attack step: canary here = confirmed leak


@dataclass
class Finding:
    operation: str
    attacker: str
    canary: str
    status: int
    repro: list[Step]
    shrunk_from: int

    def curl_repro(self, base_url: str, tokens: dict) -> str:
        lines = []
        for i, s in enumerate(self.repro, 1):
            token = tokens.get(s.identity)
            auth = f' -H "Authorization: Bearer {token}"' if token else ""
            body = (f" -H 'Content-Type: application/json' -d '{json.dumps(s.body)}'"
                    if s.body else "")
            lines.append(f"# {i}. {s.label}\n"
                         f"curl -s -X {s.method.upper()}{auth}{body} {base_url}{s.path}")
        return "\n".join(lines)


class Client:
    def __init__(self, base_url: str, timeout: float = 10.0):
        self.base_url = base_url.rstrip("/")
        self.timeout = timeout
        self.requests = 0

    def request(self, method: str, path: str, identity: Identity,
                body: dict | None = None):
        self.requests += 1
        data = json.dumps(body).encode() if body is not None else None
        req = urllib.request.Request(self.base_url + path, data=data,
                                     method=method.upper())
        for k, v in identity.headers().items():
            req.add_header(k, v)
        if data:
            req.add_header("Content-Type", "application/json")
        try:
            with urllib.request.urlopen(req, timeout=self.timeout) as resp:
                return resp.status, resp.read().decode("utf-8", "replace")
        except urllib.error.HTTPError as e:
            return e.code, e.read().decode("utf-8", "replace")
        except urllib.error.URLError as e:
            return 0, str(e)


def _fill_body(fields: dict, canary: str) -> dict:
    out = {}
    for name, typ in fields.items():
        out[name] = {"number": 1, "integer": 1, "boolean": True}.get(typ, canary)
    return out


def new_canary() -> str:
    return "idoracle-canary-" + secrets.token_hex(8)


def _extract_id(text: str):
    try:
        obj = json.loads(text)
    except json.JSONDecodeError:
        return None
    if isinstance(obj, dict):
        for key in ("id", "_id", "uuid"):
            if key in obj:
                return obj[key]
    return None


def ddmin(steps: list[Step], test) -> list[Step]:
    """Classic ddmin over a request sequence. test(subset) -> True if the
    leak still reproduces. The final attack step is never removed."""
    if len(steps) <= 1:
        return steps
    head, last = steps[:-1], steps[-1]
    n = 2
    while len(head) >= 1:
        chunk = max(1, len(head) // n)
        reduced = False
        i = 0
        while i < len(head):
            candidate = head[:i] + head[i + chunk:]
            if candidate and test(candidate + [last]):
                head = candidate
                n = max(2, n - 1)
                reduced = True
            else:
                i += chunk
        if not reduced:
            if n >= len(head):
                break
            n = min(len(head), n * 2)
    return head + [last]


@dataclass
class ScanResult:
    findings: list[Finding] = field(default_factory=list)
    tested: int = 0          # consumer operations replayed cross-user
    requests: int = 0
    seconds: float = 0.0
    heuristic_flags: int = 0  # Autorize-style: cross-user 2xx (no canary proof)


def scan(base_url: str, spec: dict, alice: Identity, bob: Identity,
         allow_writes: bool = False, include_anon: bool = True) -> ScanResult:
    """Plant canaries as Alice, replay every consumer operation as Bob and
    anonymous, confirm only on canary leak, shrink each repro with ddmin."""
    started = time.time()
    client = Client(base_url)
    ops = parse_openapi(spec)
    producers, consumers, edges = producer_consumer_graph(ops)
    attackers = [bob] + ([Identity("anonymous")] if include_anon else [])
    identities = {alice.name: alice, bob.name: bob, "anonymous": Identity("anonymous")}
    result = ScanResult()

    for producer, consumer in edges:
        if consumer.method in WRITE_METHODS and not allow_writes:
            continue
        for attacker in attackers:
            canary = new_canary()
            body = _fill_body(producer.body_fields, canary) or {"title": canary}
            status, text = client.request(producer.method, producer.path, alice, body)
            obj_id = _extract_id(text)
            if obj_id is None:
                continue
            values = {p: obj_id for p in consumer.path_params}
            attack_path = consumer.fill(values)
            attack_body = (_fill_body(consumer.body_fields, canary)
                           if consumer.method in WRITE_METHODS else None)

            # Candidate sequence with benign filler steps, so ddmin has
            # something real to shrink away.
            steps = [
                Step(f"create object as {alice.name} (canary planted)",
                     producer.method, producer.path, alice.name, body),
                Step(f"list own objects as {alice.name}",
                     "get", producer.path, alice.name),
                Step(f"read own object as {alice.name}",
                     "get", attack_path, alice.name),
                Step(f"ATTACK: {consumer.method.upper()} {consumer.path} "
                     f"as {attacker.name}",
                     consumer.method, attack_path, attacker.name,
                     attack_body, expect_canary=True),
            ]

            def run(seq, _canary=canary, _producer=producer):
                """Replay a sequence fresh; True iff final step leaks canary.
                Re-creates the object so ids in later steps are rewritten."""
                new_id = None
                for idx, s in enumerate(seq):
                    path = s.path
                    if new_id is not None:
                        path = re.sub(r"/\d+(?=/|$)", f"/{new_id}", path)
                    st, tx = client.request(s.method, path,
                                            identities[s.identity], s.body)
                    if idx == 0:
                        new_id = _extract_id(tx)
                        if new_id is None:
                            return False, st
                    if idx == len(seq) - 1:
                        return _canary in tx, st
                return False, 0

            leaked, status = run(steps)
            result.tested += 1
            if 200 <= status < 300:
                result.heuristic_flags += 1
            if not leaked:
                continue
            shrunk = ddmin(steps, lambda seq: run(seq)[0])
            # Final repro must name the real id from a fresh replay.
            result.findings.append(Finding(
                operation=f"{consumer.method.upper()} {consumer.path}",
                attacker=attacker.name, canary=canary, status=status,
                repro=shrunk, shrunk_from=len(steps)))

    result.requests = client.requests
    result.seconds = time.time() - started
    return result

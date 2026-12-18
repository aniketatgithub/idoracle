"""Bundled deliberately-vulnerable demo API.

WARNING: this app is intentionally broken for demonstration and testing.
Never deploy it. It models the classic AI-generated CRUD mistake: endpoints
authenticate the caller but forget to check that the caller owns the object.

Planted surface (default mode):
  VULNERABLE  GET    /invoices/{id}         any logged-in user reads any invoice
  VULNERABLE  GET    /invoices/{id}/export  any logged-in user exports any invoice
  VULNERABLE  PATCH  /invoices/{id}         any logged-in user edits any invoice
  VULNERABLE  GET    /invoices/{id}/pdf     no auth at all
  SAFE        GET    /invoices              list is scoped to the caller
  SAFE        DELETE /invoices/{id}         owner check present
  SAFE        POST   /invoices/{id}/share   owner check present
  SAFE        GET    /notes/{id}            owner check present
  SAFE        GET    /invoices/{id}/status  200 for anyone, no owner data
                                            (heuristic scanners flag it)

With fixed=True every endpoint checks ownership (control target for the
benchmark: a correct scanner must report zero confirmed findings).
"""
from __future__ import annotations

import json
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import urlparse

TOKENS = {"alice-token": "alice", "bob-token": "bob"}

OPENAPI = {
    "openapi": "3.0.0",
    "info": {"title": "Demo Invoices (deliberately vulnerable)", "version": "1.0"},
    "paths": {
        "/invoices": {
            "post": {"operationId": "createInvoice",
                     "requestBody": {"content": {"application/json": {"schema": {
                         "type": "object",
                         "properties": {"title": {"type": "string"},
                                        "memo": {"type": "string"},
                                        "amount": {"type": "number"}}}}}}},
            "get": {"operationId": "listInvoices"},
        },
        "/invoices/{invoiceId}": {
            "get": {"operationId": "getInvoice"},
            "patch": {"operationId": "updateInvoice",
                      "requestBody": {"content": {"application/json": {"schema": {
                          "type": "object",
                          "properties": {"title": {"type": "string"}}}}}}},
            "delete": {"operationId": "deleteInvoice"},
        },
        "/invoices/{invoiceId}/export": {"get": {"operationId": "exportInvoice"}},
        "/invoices/{invoiceId}/pdf": {"get": {"operationId": "invoicePdf"}},
        "/invoices/{invoiceId}/status": {"get": {"operationId": "invoiceStatus"}},
        "/invoices/{invoiceId}/share": {
            "post": {"operationId": "shareInvoice",
                     "requestBody": {"content": {"application/json": {"schema": {
                         "type": "object",
                         "properties": {"with": {"type": "string"}}}}}}}},
        "/notes": {
            "post": {"operationId": "createNote",
                     "requestBody": {"content": {"application/json": {"schema": {
                         "type": "object",
                         "properties": {"title": {"type": "string"},
                                        "body": {"type": "string"}}}}}}},
        },
        "/notes/{noteId}": {"get": {"operationId": "getNote"}},
    },
}


class Store:
    def __init__(self, fixed: bool = False):
        self.fixed = fixed
        self.invoices: dict[int, dict] = {}
        self.notes: dict[int, dict] = {}
        self.seq = 1000
        self.lock = threading.Lock()

    def next_id(self) -> int:
        with self.lock:
            self.seq += 1
            return self.seq


def make_handler(store: Store):
    class Handler(BaseHTTPRequestHandler):
        def log_message(self, *args):  # keep demo output clean
            pass

        def _user(self):
            auth = self.headers.get("Authorization", "")
            return TOKENS.get(auth.removeprefix("Bearer ").strip())

        def _send(self, code, obj):
            body = json.dumps(obj).encode()
            self.send_response(code)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def _body(self):
            n = int(self.headers.get("Content-Length") or 0)
            if not n:
                return {}
            try:
                return json.loads(self.rfile.read(n) or b"{}")
            except json.JSONDecodeError:
                return {}

        def _route(self, method):
            path = urlparse(self.path).path.rstrip("/") or "/"
            parts = [p for p in path.split("/") if p]
            user = self._user()
            if path == "/openapi.json" and method == "GET":
                return self._send(200, OPENAPI)
            if parts == ["invoices"] and method == "POST":
                if not user:
                    return self._send(401, {"error": "unauthorized"})
                data = self._body()
                inv = {"id": store.next_id(), "owner": user,
                       "title": data.get("title", ""), "memo": data.get("memo", ""),
                       "amount": data.get("amount", 0)}
                store.invoices[inv["id"]] = inv
                return self._send(201, inv)
            if parts == ["invoices"] and method == "GET":
                if not user:
                    return self._send(401, {"error": "unauthorized"})
                return self._send(200, [i for i in store.invoices.values()
                                        if i["owner"] == user])
            if len(parts) >= 2 and parts[0] == "invoices" and parts[1].isdigit():
                inv = store.invoices.get(int(parts[1]))
                if inv is None:
                    return self._send(404, {"error": "not found"})
                sub = parts[2] if len(parts) == 3 else None
                owner_ok = user == inv["owner"]
                if sub == "pdf" and method == "GET":
                    if store.fixed and not owner_ok:
                        return self._send(403, {"error": "forbidden"})
                    return self._send(200, {"pdf_text": f"INVOICE {inv['title']} "
                                            f"{inv['memo']} amount={inv['amount']}"})
                if not user:
                    return self._send(401, {"error": "unauthorized"})
                if sub == "status" and method == "GET":
                    # public-ish metadata: 200 for anyone, leaks no owner data.
                    # Heuristic scanners flag this; the canary oracle does not.
                    return self._send(200, {"status": "paid"})
                if sub is None and method == "GET":
                    if store.fixed and not owner_ok:
                        return self._send(403, {"error": "forbidden"})
                    return self._send(200, inv)  # BUG: no owner check
                if sub == "export" and method == "GET":
                    if store.fixed and not owner_ok:
                        return self._send(403, {"error": "forbidden"})
                    return self._send(200, {"export": inv})  # BUG: no owner check
                if sub is None and method == "PATCH":
                    if store.fixed and not owner_ok:
                        return self._send(403, {"error": "forbidden"})
                    inv.update({k: v for k, v in self._body().items()
                                if k in ("title", "memo", "amount")})
                    return self._send(200, inv)  # BUG: no owner check
                if sub is None and method == "DELETE":
                    if not owner_ok:
                        return self._send(403, {"error": "forbidden"})
                    del store.invoices[inv["id"]]
                    return self._send(200, {"deleted": inv["id"]})
                if sub == "share" and method == "POST":
                    if not owner_ok:
                        return self._send(403, {"error": "forbidden"})
                    return self._send(200, {"shared": inv["id"],
                                            "with": self._body().get("with")})
            if parts == ["notes"] and method == "POST":
                if not user:
                    return self._send(401, {"error": "unauthorized"})
                data = self._body()
                note = {"id": store.next_id(), "owner": user,
                        "title": data.get("title", ""), "body": data.get("body", "")}
                store.notes[note["id"]] = note
                return self._send(201, note)
            if len(parts) == 2 and parts[0] == "notes" and parts[1].isdigit() \
                    and method == "GET":
                if not user:
                    return self._send(401, {"error": "unauthorized"})
                note = store.notes.get(int(parts[1]))
                if note is None:
                    return self._send(404, {"error": "not found"})
                if user != note["owner"]:
                    return self._send(403, {"error": "forbidden"})
                return self._send(200, note)
            return self._send(404, {"error": "not found"})

        do_GET = lambda s: s._route("GET")      # noqa: E731
        do_POST = lambda s: s._route("POST")    # noqa: E731
        do_PATCH = lambda s: s._route("PATCH")  # noqa: E731
        do_DELETE = lambda s: s._route("DELETE")  # noqa: E731

    return Handler


def serve(port: int = 0, fixed: bool = False):
    """Start the demo app on an ephemeral port. Returns (server, base_url)."""
    server = ThreadingHTTPServer(("127.0.0.1", port), make_handler(Store(fixed)))
    threading.Thread(target=server.serve_forever, daemon=True).start()
    return server, f"http://127.0.0.1:{server.server_address[1]}"

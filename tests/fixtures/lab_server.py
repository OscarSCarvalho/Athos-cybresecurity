"""Servidor de LABORATÓRIO, propositalmente inseguro, para os testes da Fase 3.

Sobe só em 127.0.0.1, numa porta livre, e só enquanto o teste roda. Falhas de propósito:
- nenhum cabeçalho de segurança (HSTS, CSP, X-Content-Type-Options, X-Frame-Options...);
- cookie de sessão sem Secure/HttpOnly/SameSite;
- cabeçalho Server com versão;
- API /api/items/{id} responde 500 para id negativo ou maior que 1 milhão (o Schemathesis deve achar).

Uso manual:  python tests/fixtures/lab_server.py [porta]
"""
from __future__ import annotations

import json
import sys
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

SESSION_VALUE = "lab-sessao-valor-0001"   # valor falso; não pode aparecer em nenhum relatório

PAGE = """<!doctype html><html><head><title>Lab Athos</title></head><body>
<h1>Laboratório Athos</h1>
<a href="/about">Sobre</a> <a href="/login">Entrar</a>
<script src="/static/app.js"></script>
</body></html>"""
LOGIN = """<!doctype html><html><body><form method="post" action="/login">
<input name="user"><input name="password" type="password"><button>Entrar</button>
</form></body></html>"""

OPENAPI = {
    "openapi": "3.0.3",
    "info": {"title": "Lab Athos API", "version": "1.0"},
    "paths": {
        "/api/items/{item_id}": {
            "get": {
                "operationId": "getItem",
                "parameters": [{"name": "item_id", "in": "path", "required": True,
                                "schema": {"type": "integer"}}],
                "responses": {
                    "200": {"description": "Item", "content": {"application/json": {"schema": {
                        "type": "object", "required": ["id", "name"],
                        "properties": {"id": {"type": "integer"}, "name": {"type": "string"}}}}}},
                    "404": {"description": "Não encontrado"},
                },
            },
        },
        "/api/items": {
            "post": {
                "operationId": "createItem",
                "requestBody": {"required": True, "content": {"application/json": {"schema": {
                    "type": "object", "required": ["name"],
                    "properties": {"name": {"type": "string"}}}}}},
                "responses": {"201": {"description": "Criado"}},
            },
        },
    },
}


class LabHandler(BaseHTTPRequestHandler):
    server_version = "LabServer/1.0"
    sys_version = ""
    requests_seen: list[tuple[str, str]] = []   # (método, caminho), para os testes conferirem

    def log_message(self, *args):  # silencioso
        pass

    def _send(self, code: int, body: str, ctype: str = "text/html; charset=utf-8", cookie: bool = False):
        data = body.encode("utf-8")
        self.send_response(code)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(data)))
        if cookie:
            self.send_header("Set-Cookie", f"session={SESSION_VALUE}; Path=/")
        self.end_headers()
        if self.command != "HEAD":
            self.wfile.write(data)

    def do_GET(self):
        LabHandler.requests_seen.append(("GET", self.path))
        path = self.path.split("?", 1)[0]
        if path == "/":
            return self._send(200, PAGE, cookie=True)
        if path == "/about":
            return self._send(200, "<html><body>Sobre o laboratório.</body></html>")
        if path == "/login":
            return self._send(200, LOGIN)
        if path == "/static/app.js":
            return self._send(200, "console.log('lab');", "application/javascript")
        if path == "/openapi.json":
            return self._send(200, json.dumps(OPENAPI), "application/json")
        if path.startswith("/api/items/"):
            raw = path.rsplit("/", 1)[-1]
            try:
                item_id = int(raw)
            except ValueError:
                return self._send(404, json.dumps({"error": "not found"}), "application/json")
            if item_id < 0 or item_id > 1_000_000:   # falha proposital (sem validação)
                return self._send(500, "Internal Server Error", "text/plain")
            return self._send(200, json.dumps({"id": item_id, "name": f"item {item_id}"}), "application/json")
        return self._send(404, "<html><body>404</body></html>")

    def do_HEAD(self):
        self.do_GET()

    def do_POST(self):
        LabHandler.requests_seen.append(("POST", self.path))
        length = int(self.headers.get("Content-Length") or 0)
        self.rfile.read(length)
        if self.path.split("?", 1)[0] == "/api/items":
            return self._send(201, json.dumps({"id": 1, "name": "novo"}), "application/json")
        return self._send(404, "")


def start(port: int = 0) -> tuple[ThreadingHTTPServer, str]:
    """Sobe o laboratório em segundo plano e devolve (servidor, url_base)."""
    LabHandler.requests_seen = []
    server = ThreadingHTTPServer(("127.0.0.1", port), LabHandler)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    return server, f"http://127.0.0.1:{server.server_address[1]}"


if __name__ == "__main__":
    srv, url = start(int(sys.argv[1]) if len(sys.argv) > 1 else 8099)
    print(f"Laboratório em {url} (Ctrl+C para parar)")
    try:
        threading.Event().wait()
    except KeyboardInterrupt:
        srv.shutdown()

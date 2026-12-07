import base64
import json
import socket
import socketserver
import threading

from crypto_utils import (
    cert_der,
    check_certificate,
    create_root,
    issue_certificate,
    load_cert,
    load_public,
    subject_name,
)


class CertificateAuthority:
    def __init__(self, name="Root CA"):
        self.key, self.cert = create_root(name)
        self.serials = {}
        self.revoked = set()
        self.lock = threading.Lock()
        self.requests = {"root": 0, "issue": 0, "verify": 0, "revoke": 0}

    def root(self):
        return cert_der(self.cert)

    def handle(self, request):
        command = request.get("cmd")
        with self.lock:
            if command in self.requests:
                self.requests[command] += 1
            if command == "root":
                return {"ok": True, "root": base64.b64encode(self.root()).decode()}
            if command == "issue":
                public = load_public(base64.b64decode(request["public"]))
                cert = issue_certificate(self.key, self.cert, request["name"], public)
                self.serials.setdefault(request["name"], set()).add(cert.serial_number)
                return {"ok": True, "cert": base64.b64encode(cert_der(cert)).decode()}
            if command == "verify":
                cert = load_cert(base64.b64decode(request["cert"]))
                valid, reason = check_certificate(cert, self.cert)
                if valid and cert.serial_number in self.revoked:
                    valid, reason = False, "сертифікат відкликано"
                return {"ok": True, "valid": valid, "reason": reason, "subject": subject_name(cert)}
            if command == "revoke":
                for serial in self.serials.get(request["name"], set()):
                    self.revoked.add(serial)
                return {"ok": True}
        return {"ok": False, "error": "невідома команда"}


class _Handler(socketserver.StreamRequestHandler):
    def handle(self):
        for line in self.rfile:
            try:
                response = self.server.authority.handle(json.loads(line))
            except Exception as error:
                response = {"ok": False, "error": str(error)}
            self.wfile.write(json.dumps(response).encode() + b"\n")


class _Server(socketserver.ThreadingTCPServer):
    allow_reuse_address = True
    daemon_threads = True


def start_ca_server(authority, host="127.0.0.1", port=0):
    server = _Server((host, port), _Handler)
    server.authority = authority
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    return server, server.server_address


class CAClient:
    def __init__(self, host, port):
        self.address = (host, port)
        self.calls = 0

    def _call(self, request):
        self.calls += 1
        with socket.create_connection(self.address, timeout=5) as connection:
            connection.sendall(json.dumps(request).encode() + b"\n")
            reply = connection.makefile("rb").readline()
        response = json.loads(reply)
        if not response.get("ok"):
            raise RuntimeError(response.get("error", "помилка сервера сертифікації"))
        return response

    def root(self):
        return base64.b64decode(self._call({"cmd": "root"})["root"])

    def issue(self, name, public_key_der):
        response = self._call({"cmd": "issue", "name": name, "public": base64.b64encode(public_key_der).decode()})
        return base64.b64decode(response["cert"])

    def verify(self, certificate_der):
        response = self._call({"cmd": "verify", "cert": base64.b64encode(certificate_der).decode()})
        return response["valid"], response["reason"]

    def revoke(self, name):
        self._call({"cmd": "revoke", "name": name})

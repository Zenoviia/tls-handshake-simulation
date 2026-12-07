import base64
import hmac
import json
import os

from crypto_utils import (
    Channel,
    DecryptError,
    ReplayError,
    check_certificate,
    derive_keys,
    finished_data,
    generate_key,
    group_open,
    group_seal,
    load_cert,
    load_public,
    public_der,
    rsa_decrypt,
    rsa_encrypt,
)


class HandshakeError(Exception):
    pass


def pack(kind, **fields):
    body = {"t": kind}
    for key, value in fields.items():
        if isinstance(value, bytes):
            body[key + "_b64"] = base64.b64encode(value).decode()
        else:
            body[key] = value
    return json.dumps(body, separators=(",", ":")).encode()


def unpack(raw):
    result = {}
    for key, value in json.loads(raw).items():
        if key.endswith("_b64"):
            result[key[:-4]] = base64.b64decode(value)
        else:
            result[key] = value
    return result


class Session:
    def __init__(self, peer, role, channel):
        self.peer = peer
        self.role = role
        self.channel = channel
        self.established = None


class Node:
    def __init__(self, name, network, mode="extended", ca=None):
        self.name = name
        self.network = network
        self.mode = mode
        self.ca = ca
        self.key = generate_key()
        self.certificate = None
        self.root_cert = None
        if mode == "extended":
            self.root_cert = load_cert(ca.root())
            self.certificate = ca.issue(name, public_der(self.key))
        self.handshakes = {}
        self.sessions = {}
        self.inbox = []
        self.group_keys = {}
        self.group_seen = set()
        self.broadcast_counter = 0
        self.broadcasts = []
        self.failures = []
        network.add_node(self)

    def say(self, text):
        self.network.events.append((self.network.time, f"{self.name}: {text}"))

    def connect(self, peer):
        client_random = os.urandom(32)
        hello = pack("hello", random=client_random, mode=self.mode)
        self.handshakes[peer] = {"role": "client", "client_random": client_random, "transcript": [hello]}
        self.say(f"надсилає привіт вузлу {peer}")
        self.network.send(self.name, peer, hello)

    def on_message(self, source, raw):
        try:
            message = unpack(raw)
            getattr(self, "handle_" + message["t"])(source, message, raw)
        except (HandshakeError, DecryptError, ReplayError) as error:
            self.handshakes.pop(source, None)
            self.failures.append((source, str(error)))
            self.say(f"відхилено повідомлення від {source}: {error}")

    def handle_hello(self, source, message, raw):
        server_random = os.urandom(32)
        if self.mode == "extended":
            reply = pack("server_hello", random=server_random, mode=self.mode, name=self.name, cert=self.certificate)
        else:
            reply = pack(
                "server_hello", random=server_random, mode=self.mode, name=self.name, public=public_der(self.key)
            )
        self.handshakes[source] = {
            "role": "server",
            "client_random": message["random"],
            "server_random": server_random,
            "transcript": [raw, reply],
        }
        self.say(f"відповідає вузлу {source} повідомленням «привіт сервера»")
        self.network.send(self.name, source, reply)

    def handle_server_hello(self, source, message, raw):
        state = self.handshakes.get(source)
        if state is None or state["role"] != "client":
            raise HandshakeError("несподіване повідомлення «привіт сервера»")
        state["transcript"].append(raw)
        if self.mode == "extended":
            certificate = load_cert(message["cert"])
            valid, reason = check_certificate(certificate, self.root_cert, expected_name=source)
            if not valid:
                raise HandshakeError(f"сертифікат вузла {source} відхилено: {reason}")
            valid, reason = self.ca.verify(message["cert"])
            if not valid:
                raise HandshakeError(f"сервер сертифікації відхилив сертифікат вузла {source}: {reason}")
            server_public = certificate.public_key()
            self.say(f"перевірив сертифікат вузла {source} у центрі сертифікації")
        else:
            server_public = load_public(message["public"])
            self.say(f"прийняв відкритий ключ вузла {source} без перевірки (базовий варіант)")
        premaster = os.urandom(48)
        keys = derive_keys(premaster, state["client_random"], message["random"])
        exchange = pack("key_exchange", secret=rsa_encrypt(server_public, premaster))
        state["transcript"].append(exchange)
        state["keys"] = keys
        state["channel"] = Channel(keys["client_write"], keys["server_write"], b"CLNT", b"SRVR")
        verify = finished_data(keys["finished"], b"client finished", state["transcript"])
        finished = pack("finished", verify=state["channel"].seal(verify, b"finished"))
        state["transcript"].append(finished)
        self.say(f"надсилає секрет premaster, зашифрований відкритим ключем вузла {source}")
        self.network.send(self.name, source, exchange)
        self.network.send(self.name, source, finished)

    def handle_key_exchange(self, source, message, raw):
        state = self.handshakes.get(source)
        if state is None or state["role"] != "server":
            raise HandshakeError("несподіваний обмін ключами")
        state["transcript"].append(raw)
        premaster = rsa_decrypt(self.key, message["secret"])
        keys = derive_keys(premaster, state["client_random"], state["server_random"])
        state["keys"] = keys
        state["channel"] = Channel(keys["server_write"], keys["client_write"], b"SRVR", b"CLNT")
        self.say(f"розшифрував секрет premaster вузла {source} і згенерував ключі сеансу")

    def handle_finished(self, source, message, raw):
        state = self.handshakes.get(source)
        if state is None or "channel" not in state:
            raise HandshakeError("несподіване повідомлення «готовий»")
        channel = state["channel"]
        if state["role"] == "server":
            expected = finished_data(state["keys"]["finished"], b"client finished", state["transcript"])
            received = channel.open(message["verify"], b"finished")
            if not hmac.compare_digest(expected, received):
                raise HandshakeError("повідомлення «готовий» клієнта не збігається з очікуваним")
            state["transcript"].append(raw)
            verify = finished_data(state["keys"]["finished"], b"server finished", state["transcript"])
            self.network.send(self.name, source, pack("finished", verify=channel.seal(verify, b"finished")))
            self.sessions[source] = Session(source, "server", channel)
            self.sessions[source].established = self.network.time
            self.handshakes.pop(source)
            self.say(f"перевірив повідомлення «готовий» вузла {source}, захищений канал встановлено")
        else:
            expected = finished_data(state["keys"]["finished"], b"server finished", state["transcript"])
            received = channel.open(message["verify"], b"finished")
            if not hmac.compare_digest(expected, received):
                raise HandshakeError("повідомлення «готовий» сервера не збігається з очікуваним")
            self.sessions[source] = Session(source, "client", channel)
            self.sessions[source].established = self.network.time
            self.handshakes.pop(source)
            self.say(f"перевірив повідомлення «готовий» вузла {source}, захищений канал встановлено")

    def send_data(self, peer, payload):
        session = self.sessions[peer]
        plaintext = json.dumps(payload, ensure_ascii=False).encode()
        blob = session.channel.seal(plaintext, f"{self.name}>{peer}".encode())
        self.network.send(self.name, peer, pack("data", blob=blob))

    def handle_data(self, source, message, raw):
        session = self.sessions.get(source)
        if session is None:
            raise HandshakeError("дані без встановленого захищеного каналу")
        plaintext = session.channel.open(message["blob"], f"{source}>{self.name}".encode())
        payload = json.loads(plaintext)
        if payload.get("kind") == "group_key":
            self.group_keys[payload["group"]] = base64.b64decode(payload["key"])
            self.say(f"отримав груповий ключ {payload['group']} від вузла {source}")
        else:
            self.inbox.append((source, payload))

    def create_group(self, group):
        key = os.urandom(32)
        self.group_keys[group] = key
        return key

    def send_group_key(self, peer, group):
        self.send_data(
            peer, {"kind": "group_key", "group": group, "key": base64.b64encode(self.group_keys[group]).decode()}
        )

    def broadcast(self, group, payload, method="tree"):
        self.broadcast_counter += 1
        body = dict(payload)
        body["seq"] = self.broadcast_counter
        plaintext = json.dumps(body, ensure_ascii=False).encode()
        blob = group_seal(self.group_keys[group], plaintext, f"{group}:{self.name}".encode())
        self.network.broadcast(self.name, pack("bcast", group=group, blob=blob), method)

    def handle_bcast(self, source, message, raw):
        self.on_broadcast(source, raw)

    def on_broadcast(self, origin, raw):
        message = unpack(raw)
        key = self.group_keys.get(message["group"])
        if key is None:
            self.broadcasts.append((origin, None))
            return
        try:
            plaintext = group_open(key, message["blob"], f"{message['group']}:{origin}".encode())
        except DecryptError as error:
            self.failures.append((origin, str(error)))
            return
        payload = json.loads(plaintext)
        marker = (origin, message["group"], payload["seq"])
        if marker in self.group_seen:
            return
        self.group_seen.add(marker)
        self.broadcasts.append((origin, payload))

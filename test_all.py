import datetime
import hashlib
import sys

from ca_server import CertificateAuthority, start_ca_server, CAClient
from crypto_utils import (
    Channel,
    DecryptError,
    ReplayError,
    check_certificate,
    create_root,
    derive_keys,
    generate_key,
    issue_certificate,
    load_cert,
    cert_der,
    public_der,
)
from demo import PlainHost, build_fat_tree, permutation, start_ca
from network import Network
from tls_node import Node, pack, unpack
from topology import fat_tree, oversubscribed_tree

failed = 0


def report(name, ok, details):
    global failed
    if not ok:
        failed += 1
    print(f"{'Перевірка пройдена' if ok else 'Перевірка не пройдена'}: {name} — {details}")


def test_certificates():
    root_key, root = create_root()
    key = generate_key()
    cert = issue_certificate(root_key, root, "H1", key.public_key())
    ok, reason = check_certificate(cert, root, "H1")
    report("сертифікат, виданий кореневим центром, приймається", ok, reason)
    ok, reason = check_certificate(cert, root, "H2")
    report("сертифікат з іншим ім'ям відхиляється", not ok, reason)
    other_key, other_root = create_root("Other CA")
    ok, reason = check_certificate(cert, other_root, "H1")
    report("сертифікат не проходить перевірку чужим кореневим сертифікатом", not ok, reason)
    forged = issue_certificate(other_key, root, "H1", key.public_key())
    ok, reason = check_certificate(forged, root, "H1")
    report("сертифікат, підписаний чужим ключем із підробленим видавцем, відхиляється", not ok, reason)
    future = datetime.datetime.now(datetime.timezone.utc) + datetime.timedelta(days=400)
    ok, reason = check_certificate(cert, root, "H1", now=future)
    report("прострочений сертифікат відхиляється", not ok, reason)


def test_keys_and_channel():
    keys = derive_keys(b"p" * 48, b"c" * 32, b"s" * 32)
    again = derive_keys(b"p" * 48, b"c" * 32, b"s" * 32)
    other = derive_keys(b"q" * 48, b"c" * 32, b"s" * 32)
    report("ключі сеансу детерміновані для однакових вхідних даних", keys == again, "ключі збігаються")
    report("інший секрет дає інші ключі", keys["client_write"] != other["client_write"], "ключі відрізняються")
    report("ключі клієнта й сервера різні", keys["client_write"] != keys["server_write"], "напрямки розділені")
    client = Channel(keys["client_write"], keys["server_write"], b"CLNT", b"SRVR")
    server = Channel(keys["server_write"], keys["client_write"], b"SRVR", b"CLNT")
    blob = client.seal(b"hello", b"aad")
    report("канал розшифровує повідомлення", server.open(blob, b"aad") == b"hello", "текст збігається")
    try:
        server.open(blob, b"aad")
        report("повторне повідомлення відхиляється", False, "прийнято")
    except ReplayError as error:
        report("повторне повідомлення відхиляється", True, str(error))
    blob2 = bytearray(client.seal(b"hello", b"aad"))
    blob2[-1] ^= 1
    try:
        server.open(bytes(blob2), b"aad")
        report("змінене повідомлення відхиляється", False, "прийнято")
    except DecryptError as error:
        report("змінене повідомлення відхиляється", True, str(error))
    blob3 = client.seal(b"hello", b"aad")
    try:
        server.open(blob3, b"other")
        report("змінені додаткові дані відхиляються", False, "прийнято")
    except DecryptError as error:
        report("змінені додаткові дані відхиляються", True, str(error))


def test_basic():
    network = Network()
    a = Node("A", network, "basic")
    b = Node("B", network, "basic")
    network.add_link("A", "B")
    a.connect("B")
    network.run()
    report("базове рукостискання встановлює канал", "B" in a.sessions and "A" in b.sessions, "сесії створено на обох вузлах")
    a.send_data("B", {"text": "привіт"})
    b.send_data("A", {"text": "відповідь"})
    network.run()
    report("дані проходять в обидва боки", b.inbox[0][1]["text"] == "привіт" and a.inbox[0][1]["text"] == "відповідь", "тексти збігаються")


def test_fat_tree_topology():
    network = Network()
    hosts = fat_tree(network, 4, lambda name: PlainHost(name, network))
    switches = len(network.nodes) - len(hosts)
    report("жирне дерево k=4 має 16 хостів і 20 комутаторів", len(hosts) == 16 and switches == 20, f"хостів {len(hosts)}, комутаторів {switches}")
    report("кількість ліній у жирному дереві k=4", len(network.links) == 48, f"ліній {len(network.links)}")
    degrees = {name: len(network.neighbors(name)) for name in network.nodes if name not in hosts}
    report("кожен комутатор має по 4 лінії", set(degrees.values()) == {4}, "степінь комутаторів 4")
    report("будь-яка пара хостів з'єднана", all(network.reachable(a, b) for a in hosts for b in hosts), "маршрути існують")
    report("шлях між подами складається із 6 перехідів", len(network.path("H1", "H16")) - 1 == 6, " – ".join(network.path("H1", "H16")))
    report("шлях усередині пода складається з 4 перехідів", len(network.path("H1", "H3")) - 1 == 4, " – ".join(network.path("H1", "H3")))
    report("між подами 4 рівнозначні шляхи", len(network.routes["E11"]["H16"]) == 2 and len(network.routes["A11"]["H16"]) == 2, "по два варіанти на рівнях E і A")


def test_extended():
    authority, server, ca = start_ca()
    network, nodes = build_fat_tree("extended", ca)
    nodes["H1"].connect("H16")
    network.run()
    report("рукостискання між хостами різних подів", "H16" in nodes["H1"].sessions and "H1" in nodes["H16"].sessions, "канал встановлено")
    text = ("рядок\n" * 200).encode()
    nodes["H1"].send_data("H16", {"text": text.decode(), "sha": hashlib.sha256(text).hexdigest()})
    network.run()
    payload = nodes["H16"].inbox[0][1]
    report("файл на 1200 байтів передано без втрат", hashlib.sha256(payload["text"].encode()).hexdigest() == payload["sha"], "хеші збігаються")
    server.shutdown()


def test_all_to_one():
    authority, server, ca = start_ca()
    network, nodes = build_fat_tree("extended", ca)
    hosts = [name for name in network.hosts() if name != "H16"]
    for name in hosts:
        nodes[name].connect("H16")
    network.run()
    report("усі 15 хостів встановили канал із приймачем", len(nodes["H16"].sessions) == 15, f"каналів {len(nodes['H16'].sessions)}")
    for name in hosts:
        nodes[name].send_data("H16", {"text": f"звіт {name}"})
    network.run()
    got = sorted(payload["text"] for _, payload in nodes["H16"].inbox)
    expected = sorted(f"звіт {name}" for name in hosts)
    report("приймач отримав 15 звітів без втрат і підміни", got == expected, f"отримано {len(got)}")
    keys = {id(nodes["H16"].sessions[name].channel) for name in hosts}
    report("кожен канал має власні ключі", len(keys) == 15, "15 незалежних каналів")
    nodes["H16"].create_group("g")
    for name in hosts:
        nodes["H16"].send_group_key(name, "g")
    network.run()
    nodes["H16"].broadcast("g", {"text": "готово"}, "tree")
    network.run()
    delivered = sum(1 for name in hosts if nodes[name].broadcasts and nodes[name].broadcasts[-1][1]["text"] == "готово")
    report("групове підтвердження за деревом дійшло до всіх", delivered == 15, f"отримали {delivered} із 15")
    server.shutdown()


def test_non_blocking():
    size = 4000
    single = Network()
    fat_tree(single, 4, lambda name: PlainHost(name, single))
    single.send("H1", "H9", b"x" * size)
    single.run()
    base = single.time
    spray = Network(ecmp="packet")
    hosts = fat_tree(spray, 4, lambda name: PlainHost(name, spray))
    spread = permutation(spray, hosts, size, 8)
    blocked = Network()
    group = oversubscribed_tree(blocked, 4, 4, lambda name: PlainHost(name, blocked))
    narrow = permutation(blocked, group, size, 8)
    report("жирне дерево з розподілом пакетів не сповільнює потоки між подами", spread <= base * 1.05, f"{spread:.2f} с проти {base:.2f} с для одного потоку")
    report("дерево з обмеженою верхньою лінією сповільнює потоки", narrow > base * 2, f"{narrow:.2f} с проти {base:.2f} с")


def test_attacks():
    authority, server, ca = start_ca()
    network = Network()
    a = Node("A", network, "extended", ca)
    b = Node("B", network, "extended", ca)
    network.add_link("A", "B")
    rogue_key, rogue_root = create_root("Rogue CA")
    rogue_cert = cert_der(issue_certificate(rogue_key, rogue_root, "B", generate_key().public_key()))
    original = network.send

    def substitute(source, target, payload):
        message = unpack(payload)
        if message["t"] == "server_hello":
            return original(source, target, pack("server_hello", random=message["random"], mode="extended", name="B", cert=rogue_cert))
        return original(source, target, payload)

    network.send = substitute
    a.connect("B")
    network.run()
    network.send = original
    report("сертифікат від чужого центру відхилено клієнтом", bool(a.failures) and "B" not in a.sessions, a.failures[-1][1] if a.failures else "не виявлено")
    server.shutdown()


tests = [
    test_certificates,
    test_keys_and_channel,
    test_basic,
    test_fat_tree_topology,
    test_extended,
    test_all_to_one,
    test_non_blocking,
    test_attacks,
]

for test in tests:
    test()

print("Усі перевірки пройдено" if failed == 0 else f"Не пройдено перевірок: {failed}")
sys.exit(1 if failed else 0)

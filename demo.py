import base64
import hashlib
import json
import sys
import time

from ca_server import CAClient, CertificateAuthority, start_ca_server
from crypto_utils import Channel, DecryptError, derive_keys, generate_key, public_der, rsa_decrypt
from network import Network
from tls_node import Node, pack, unpack
from topology import fat_tree, oversubscribed_tree

SINK = "H16"


class PlainHost:
    is_switch = False

    def __init__(self, name, network):
        self.name = name
        self.network = network
        self.arrivals = []
        network.add_node(self)

    def on_message(self, source, raw):
        self.arrivals.append((self.network.time, source, len(raw)))

    def on_broadcast(self, origin, raw):
        pass


def start_ca():
    authority = CertificateAuthority()
    server, (host, port) = start_ca_server(authority)
    return authority, server, CAClient(host, port)


def build_fat_tree(mode, ca, k=4, mtu=128, ecmp="flow"):
    network = Network(mtu=mtu, ecmp=ecmp)
    nodes = {}

    def make_host(name):
        nodes[name] = Node(name, network, mode, ca)

    fat_tree(network, k, make_host)
    return network, nodes


def show_events(network, start=0):
    for at, text in network.events[start:]:
        print(f"[{at:7.2f} с] {text}")


def scenario_basic():
    print("Базовий варіант: два вузли, сервер надсилає клієнту відкритий ключ без сертифіката")
    network = Network()
    a = Node("Клієнт", network, "basic")
    b = Node("Сервер", network, "basic")
    network.add_link("Клієнт", "Сервер", 2000.0, 0.05)
    a.connect("Сервер")
    network.run()
    show_events(network)
    a.send_data("Сервер", {"kind": "text", "text": "Привіт, це захищене повідомлення"})
    b.send_data("Клієнт", {"kind": "text", "text": "Привіт, повідомлення отримано"})
    network.run()
    print("Сервер отримав:", b.inbox[0][1]["text"])
    print("Клієнт отримав:", a.inbox[0][1]["text"])
    print(f"Усього пакетів у мережі: {network.tx_packets}, байтів: {network.tx_bytes}")


def scenario_extended():
    print("Розширений варіант: жирне дерево (fat tree, k=4), сертифікати, сервер сертифікації")
    authority, server, ca = start_ca()
    started = time.time()
    network, nodes = build_fat_tree("extended", ca)
    print(
        f"Мережа: вузлів-хостів {len(network.hosts())}, комутаторів {len(network.nodes) - len(network.hosts())}, "
        f"ліній {len(network.links)}, розмір пакета {network.mtu} байтів (заголовок 16)"
    )
    print(f"Підготовлено ключі та сертифікати за {time.time() - started:.1f} с (реальний час)")
    source, target = "H1", SINK
    route = network.path(source, target)
    print(f"Маршрут {source} → {target}: {' – '.join(route)} ({len(route) - 1} перехідів)")
    snap = network.snapshot()
    nodes[source].connect(target)
    network.run()
    spent = network.since(snap)
    show_events(network)
    print(
        f"Рукостискання завершено за {spent['time']:.2f} с віртуального часу, пакетів {spent['packets']}, "
        f"байтів {spent['bytes']}; перевірок сертифіката в центрі сертифікації: {authority.requests['verify']}"
    )
    nodes[source].send_data(target, {"kind": "text", "text": "Привіт від H1"})
    nodes[target].send_data(source, {"kind": "text", "text": "Привіт від H16"})
    text = ("Рядок файлу про захищений обмін.\n" * 40).encode()
    nodes[source].send_data(
        target, {"kind": "file", "name": "report.txt", "sha256": hashlib.sha256(text).hexdigest(), "text": text.decode()}
    )
    snap = network.snapshot()
    network.run()
    spent = network.since(snap)
    received = nodes[target].inbox
    print(f"{target} отримав повідомлення: {received[0][1]['text']}")
    print(f"{source} отримав повідомлення: {nodes[source].inbox[0][1]['text']}")
    file_payload = received[1][1]
    ok = hashlib.sha256(file_payload["text"].encode()).hexdigest() == file_payload["sha256"]
    print(
        f"Файл {file_payload['name']} ({len(text)} байтів): хеш SHA-256 {'збігається' if ok else 'не збігається'}; "
        f"передано за {spent['time']:.2f} с, пакетів {spent['packets']}"
    )
    server.shutdown()


def link_load(network, a, b, elapsed):
    link = network.link(a, b)
    forward = link.dir_bytes[(a, b)] / (link.bandwidth * elapsed) * 100
    backward = link.dir_bytes[(b, a)] / (link.bandwidth * elapsed) * 100
    return forward, backward


def scenario_all_to_one():
    print(f"Передача «усі до одного»: 15 хостів передають звіти вузлу {SINK} через захищені канали")
    authority, server, ca = start_ca()
    network, nodes = build_fat_tree("extended", ca)
    hosts = [name for name in network.hosts() if name != SINK]
    network.reset_link_stats()
    snap = network.snapshot()
    for name in hosts:
        nodes[name].connect(SINK)
    network.run()
    handshake = network.since(snap)
    established = sorted(nodes[SINK].sessions[name].established for name in hosts if name in nodes[SINK].sessions)
    print(
        f"Захищених каналів встановлено: {len(established)} із {len(hosts)}; "
        f"перший о {established[0]:.2f} с, останній о {established[-1]:.2f} с"
    )
    print(
        f"Рукостискання: пакетів {handshake['packets']}, байтів {handshake['bytes']}, "
        f"перевірок сертифіката в центрі сертифікації {authority.requests['verify']}"
    )
    snap = network.snapshot()
    for name in hosts:
        nodes[name].send_data(
            SINK,
            {"kind": "report", "host": name, "text": f"Звіт вузла {name}: температура {20 + int(name[1:])}, стан нормальний"},
        )
    network.run()
    data = network.since(snap)
    got = sorted(nodes[SINK].inbox, key=lambda item: int(item[0][1:]))
    print(f"{SINK} отримав звітів: {len(got)} із {len(hosts)}")
    for source, payload in got[:3]:
        print(f"  {source}: {payload['text']}")
    print(f"  ... ще {len(got) - 3} звітів")
    print(f"Передача звітів: час {data['time']:.2f} с, пакетів {data['packets']}, байтів {data['bytes']}")

    total = network.time
    sink_edge = next(other for other in network.neighbors(SINK))
    into_sink, from_sink = link_load(network, sink_edge, SINK, total)
    print(f"Лінія хоста {SINK} (від комутатора {sink_edge}): вхідний напрямок {into_sink:.1f}% часу, вихідний {from_sink:.1f}%")
    worst = None
    for key, link in network.links.items():
        if SINK in key:
            continue
        for direction, size in link.dir_bytes.items():
            share = size / (link.bandwidth * total) * 100
            if worst is None or share > worst[0]:
                worst = (share, direction)
    print(f"Найбільш завантажена лінія всередині мережі: {worst[1][0]} → {worst[1][1]}, {worst[0]:.1f}% часу")
    core = sorted(name for name in network.nodes if name.startswith("C"))
    shares = []
    for name in core:
        size = sum(
            link.bytes for key, link in network.links.items() if name in key
        )
        shares.append((name, size))
    print("Байтів через кореневі комутатори: " + ", ".join(f"{name} {size}" for name, size in shares))

    nodes[SINK].create_group("collect")
    for name in hosts:
        nodes[SINK].send_group_key(name, "collect")
    network.run()
    print("Груповий ключ розіслано всім хостам через захищені канали")
    results = []
    for method in ("tree", "flood", "unicast"):
        before = [len(nodes[name].broadcasts) for name in hosts]
        snap = network.snapshot()
        nodes[SINK].broadcast("collect", {"kind": "ack", "text": f"Зібрано {len(got)} звітів"}, method)
        network.run()
        spent = network.since(snap)
        delivered = sum(1 for name, was in zip(hosts, before) if len(nodes[name].broadcasts) == was + 1)
        results.append((method, spent, delivered))
    names = {"tree": "за деревом найкоротших шляхів", "flood": "лавинна розсилка", "unicast": "окремі пакети кожному"}
    for method, spent, delivered in results:
        print(
            f"Підтвердження всім ({names[method]}): отримали {delivered} із {len(hosts)}, "
            f"пакетів {spent['packets']}, час {spent['time']:.2f} с"
        )
    server.shutdown()


def permutation(network, hosts, size, shift):
    plain = {name: network.nodes[name] for name in hosts}
    network.reset_link_stats()
    start = network.time
    for index, name in enumerate(hosts):
        target = hosts[(index + shift) % len(hosts)]
        network.send(name, target, b"x" * size)
    network.run()
    finish = max(arrival[0] for host in plain.values() for arrival in host.arrivals)
    return finish - start


def scenario_non_blocking():
    print("Порівняння жирного дерева з деревом без запасу пропускної здатності")
    size = 4000
    network = Network(ecmp="flow")
    hosts = fat_tree(network, 4, lambda name: PlainHost(name, network))
    single = Network()
    singles = fat_tree(single, 4, lambda name: PlainHost(name, single))
    single.send("H1", "H9", b"x" * size)
    single.run()
    base = single.time
    print(f"Один потік H1 → H9 ({size} байтів) на вільній мережі: {base:.2f} с")
    flow = permutation(network, hosts, size, 8)
    print(f"Усі 16 хостів одночасно передають по {size} байтів у інший під: {flow:.2f} с (балансування за потоком)")
    network = Network(ecmp="packet")
    hosts = fat_tree(network, 4, lambda name: PlainHost(name, network))
    spray = permutation(network, hosts, size, 8)
    print(f"Те саме з розподілом окремих пакетів за рівнозначними шляхами: {spray:.2f} с")
    blocked = Network()
    group_hosts = oversubscribed_tree(blocked, 4, 4, lambda name: PlainHost(name, blocked))
    tree = permutation(blocked, group_hosts, size, 8)
    print(f"Дерево з однією лінією від кожної групи до кореня (4 до 1): {tree:.2f} с")
    print(f"Сповільнення відносно вільної мережі: жирне дерево ×{spray / base:.2f} (розподіл пакетів), ×{flow / base:.2f} (за потоком); дерево без запасу ×{tree / base:.2f}")


def reassemble(packets):
    groups = {}
    for packet in packets:
        groups.setdefault((packet.origin, packet.dst, packet.msg_id), {})[packet.seq] = (packet.total, packet.data)
    messages = []
    for key, parts in groups.items():
        total = next(iter(parts.values()))[0]
        if len(parts) == total:
            messages.append((key, b"".join(parts[i][1] for i in range(total))))
    return messages


def scenario_eavesdrop():
    print("Перехоплення: що бачить проміжний комутатор на шляху між H1 і H16")
    authority, server, ca = start_ca()
    network, nodes = build_fat_tree("extended", ca)
    route = network.path("H1", SINK)
    transit = route[1]
    nodes["H1"].connect(SINK)
    network.run()
    secret = "Таємний текст, який не повинен бути видимий"
    nodes["H1"].send_data(SINK, {"kind": "text", "text": secret})
    network.run()
    print(f"Маршрут: {' – '.join(route)}; перехоплення на комутаторі {transit}")
    attacker_key = generate_key()
    counts = {}
    for key, raw in reassemble(network.capture[transit]):
        try:
            message = unpack(raw)
        except ValueError:
            continue
        kind = message["t"]
        counts[kind] = counts.get(kind, 0) + 1
        if kind == "server_hello":
            print("Бачить у відкритому вигляді: «привіт сервера» із сертифікатом (відкриті дані)")
        if kind == "key_exchange":
            try:
                rsa_decrypt(attacker_key, message["secret"])
                print("Секрет premaster розшифровано: ПОМИЛКА")
            except DecryptError:
                print("Секрет premaster: не розшифрувати без приватного ключа сервера")
        if kind == "data":
            found = secret.encode() in raw or secret.encode() in message["blob"]
            print(f"Повідомлення з даними: шифротекст {len(message['blob'])} байтів, відкритий текст у ньому {'знайдено' if found else 'не знайдено'}")
    print("Перехоплено повідомлень: " + ", ".join(f"{name} — {count}" for name, count in sorted(counts.items())))
    server.shutdown()


def patched_send(network, rule):
    original = network.send

    def send(source, target, payload):
        return original(source, target, rule(source, target, payload))

    network.send = send
    return original


def scenario_attacks():
    print("Спроби атак на рукостискання та канал")
    authority, server, ca = start_ca()
    network = Network()
    a = Node("A", network, "extended", ca)
    b = Node("B", network, "extended", ca)
    c = Node("C", network, "extended", ca)
    for pair in (("A", "B"), ("B", "C")):
        network.add_link(*pair)

    rogue = CertificateAuthority("Rogue CA")
    rogue_key = generate_key()
    forged = rogue.handle({"cmd": "issue", "name": "B", "public": base64.b64encode(public_der(rogue_key)).decode()})
    forged_cert = base64.b64decode(forged["cert"])

    def substitute(source, target, payload):
        message = unpack(payload)
        if message["t"] == "server_hello":
            return pack("server_hello", random=message["random"], mode="extended", name="B", cert=forged_cert)
        return payload

    original = patched_send(network, substitute)
    a.connect("B")
    network.run()
    network.send = original
    print("Підміна сертифіката сертифікатом від чужого центру:", a.failures[-1][1] if a.failures else "не виявлено")

    a.failures.clear()
    other = ca.issue("C", public_der(c.key))

    def wrong_name(source, target, payload):
        message = unpack(payload)
        if message["t"] == "server_hello":
            return pack("server_hello", random=message["random"], mode="extended", name="B", cert=other)
        return payload

    original = patched_send(network, wrong_name)
    a.connect("B")
    network.run()
    network.send = original
    print("Сертифікат іншого вузла замість очікуваного:", a.failures[-1][1] if a.failures else "не виявлено")

    a.failures.clear()
    ca.revoke("B")
    a.connect("B")
    network.run()
    print("Відкликаний сертифікат:", a.failures[-1][1] if a.failures else "не виявлено")

    network2 = Network()
    a2 = Node("A", network2, "extended", ca)
    b2 = Node("B", network2, "extended", ca)
    network2.add_link("A", "B")

    def tamper(source, target, payload):
        message = unpack(payload)
        if message["t"] == "finished" and source == "A":
            blob = bytearray(message["verify"])
            blob[-1] ^= 1
            return pack("finished", verify=bytes(blob))
        return payload

    original = patched_send(network2, tamper)
    a2.connect("B")
    network2.run()
    network2.send = original
    print("Змінене повідомлення «готовий»:", b2.failures[-1][1] if b2.failures else "не виявлено")
    print("Канал не встановлено:", "B" not in a2.sessions and "A" not in b2.sessions)

    network3 = Network()
    a3 = Node("A", network3, "extended", ca)
    b3 = Node("B", network3, "extended", ca)
    network3.add_link("A", "B")
    a3.connect("B")
    network3.run()
    captured = []
    original = patched_send(network3, lambda s, t, p: captured.append(p) or p)
    a3.send_data("B", {"kind": "text", "text": "Платіж 100 грн"})
    network3.run()
    network3.send = original
    network3.send("A", "B", captured[0])
    network3.run()
    print("Повторне надсилання перехопленого повідомлення:", b3.failures[-1][1] if b3.failures else "не виявлено")
    print("Отримано повідомлень на B:", len(b3.inbox))

    network4 = Network()
    a4 = Node("A", network4, "basic")
    b4 = Node("B", network4, "basic")
    network4.add_link("A", "B")
    attacker = generate_key()
    seen = {}

    def mitm(source, target, payload):
        message = unpack(payload)
        if message["t"] == "hello":
            seen["client_random"] = message["random"]
        if message["t"] == "server_hello":
            seen["server_random"] = message["random"]
            return pack("server_hello", random=message["random"], mode="basic", name="B", public=public_der(attacker))
        if message["t"] == "key_exchange":
            seen["premaster"] = rsa_decrypt(attacker, message["secret"])
        if message["t"] == "finished" and source == "A":
            seen["finished"] = message["verify"]
        return payload

    original = patched_send(network4, mitm)
    a4.connect("B")
    network4.run()
    network4.send = original
    print("Базовий варіант без сертифікатів, підміна відкритого ключа сервера: клієнт ключ прийняв, помилок не виявив:", not a4.failures)
    keys = derive_keys(seen["premaster"], seen["client_random"], seen["server_random"])
    spy = Channel(keys["server_write"], keys["client_write"], b"SRVR", b"CLNT")
    try:
        spy.open(seen["finished"], b"finished")
        print("Атакувальник розшифрував premaster, вивів ключі сеансу і прочитав повідомлення «готовий» клієнта")
    except DecryptError:
        print("Атакувальник не зміг прочитати повідомлення клієнта")
    print("Справжній сервер B повідомлення «готовий» відхилив, бо атакувальник не передав йому секрет:", "A" not in b4.sessions)
    server.shutdown()


SCENARIOS = {
    "basic": scenario_basic,
    "extended": scenario_extended,
    "all_to_one": scenario_all_to_one,
    "non_blocking": scenario_non_blocking,
    "eavesdrop": scenario_eavesdrop,
    "attacks": scenario_attacks,
}


if __name__ == "__main__":
    chosen = sys.argv[1:] or list(SCENARIOS)
    for name in chosen:
        SCENARIOS[name]()
        print()

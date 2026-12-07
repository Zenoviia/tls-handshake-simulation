import heapq
import itertools
import hashlib
from collections import defaultdict

HEADER = 16


class Switch:
    is_switch = True

    def __init__(self, name):
        self.name = name

    def on_message(self, source, raw):
        pass

    def on_broadcast(self, origin, raw):
        pass


class Link:
    def __init__(self, a, b, bandwidth, latency):
        self.a = a
        self.b = b
        self.bandwidth = bandwidth
        self.latency = latency
        self.free_at = {(a, b): 0.0, (b, a): 0.0}
        self.dir_packets = {(a, b): 0, (b, a): 0}
        self.dir_bytes = {(a, b): 0, (b, a): 0}
        self.packets = 0
        self.bytes = 0

    def cost(self, size):
        return self.latency + size / self.bandwidth


class Packet:
    __slots__ = ("kind", "origin", "dst", "msg_id", "seq", "total", "data", "prev")

    def __init__(self, kind, origin, dst, msg_id, seq, total, data):
        self.kind = kind
        self.origin = origin
        self.dst = dst
        self.msg_id = msg_id
        self.seq = seq
        self.total = total
        self.data = data
        self.prev = None


class Network:
    def __init__(self, mtu=128, ecmp="flow"):
        self.mtu = mtu
        self.ecmp = ecmp
        self.rotation = {}
        self.payload_size = mtu - HEADER
        self.nodes = {}
        self.links = {}
        self.routes = {}
        self.trees = {}
        self.queue = []
        self.order = itertools.count()
        self.ids = itertools.count(1)
        self.time = 0.0
        self.partial = {}
        self.seen = set()
        self.capture = defaultdict(list)
        self.deliveries = []
        self.events = []
        self.tx_packets = 0
        self.tx_bytes = 0
        self.dirty = True

    def add_node(self, node):
        self.nodes[node.name] = node
        self.dirty = True

    def add_switch(self, name):
        self.add_node(Switch(name))

    def hosts(self):
        return sorted(name for name, node in self.nodes.items() if not getattr(node, "is_switch", False))

    def add_link(self, a, b, bandwidth=2000.0, latency=0.05):
        self.links[frozenset((a, b))] = Link(a, b, bandwidth, latency)
        self.dirty = True

    def remove_link(self, a, b):
        del self.links[frozenset((a, b))]
        self.dirty = True

    def neighbors(self, name):
        result = []
        for key in self.links:
            if name in key:
                result.extend(other for other in key if other != name)
        return sorted(result)

    def link(self, a, b):
        return self.links[frozenset((a, b))]

    def _dijkstra(self, source):
        dist = {source: 0.0}
        prev = {}
        heap = [(0.0, source)]
        while heap:
            d, node = heapq.heappop(heap)
            if d > dist.get(node, float("inf")):
                continue
            for other in self.neighbors(node):
                nd = d + self.link(node, other).cost(self.mtu)
                if nd < dist.get(other, float("inf")) - 1e-12:
                    dist[other] = nd
                    prev[other] = node
                    heapq.heappush(heap, (nd, other))
        return dist, prev

    def _build(self):
        dists = {}
        prevs = {}
        for source in self.nodes:
            dists[source], prevs[source] = self._dijkstra(source)
        self.routes = {}
        self.trees = {}
        for source in self.nodes:
            options = {}
            for target, total in dists[source].items():
                if target == source:
                    continue
                best = []
                for other in self.neighbors(source):
                    step = self.link(source, other).cost(self.mtu)
                    if other in dists and target in dists[other] and step + dists[other][target] <= total + 1e-9:
                        best.append(other)
                options[target] = best
            self.routes[source] = options
            children = defaultdict(list)
            for target in dists[source]:
                if target != source:
                    children[prevs[source][target]].append(target)
            self.trees[source] = {key: sorted(value) for key, value in children.items()}
        self.dirty = False

    def next_hop(self, node, origin, target, seq=0):
        if self.dirty:
            self._build()
        options = self.routes[node].get(target)
        if not options:
            return None
        if len(options) == 1:
            return options[0]
        if self.ecmp == "packet":
            key = (node, tuple(options))
            index = self.rotation.get(key, 0)
            self.rotation[key] = index + 1
            return options[index % len(options)]
        digest = hashlib.sha256(f"{origin}>{target}@{node}".encode()).digest()
        return options[int.from_bytes(digest[:4], "big") % len(options)]

    def path(self, source, target):
        result = [source]
        while result[-1] != target:
            step = self.next_hop(result[-1], source, target)
            if step is None:
                return None
            result.append(step)
        return result

    def reachable(self, source, target):
        return source == target or self.next_hop(source, source, target) is not None

    def _push(self, at, function, *args):
        heapq.heappush(self.queue, (at, next(self.order), function, args))

    def _transmit(self, sender, receiver, packet):
        link = self.link(sender, receiver)
        size = len(packet.data) + HEADER
        start = max(self.time, link.free_at[(sender, receiver)])
        end = start + size / link.bandwidth
        link.free_at[(sender, receiver)] = end
        link.packets += 1
        link.bytes += size
        link.dir_packets[(sender, receiver)] += 1
        link.dir_bytes[(sender, receiver)] += size
        self.tx_packets += 1
        self.tx_bytes += size
        copy = Packet(packet.kind, packet.origin, packet.dst, packet.msg_id, packet.seq, packet.total, packet.data)
        copy.prev = sender
        self._push(end + link.latency, self._arrive, receiver, copy)

    def _fragments(self, payload):
        size = self.payload_size
        return [payload[i : i + size] for i in range(0, len(payload), size)] or [b""]

    def send(self, source, target, payload):
        if self.dirty:
            self._build()
        if not self.reachable(source, target):
            return None
        message_id = next(self.ids)
        chunks = self._fragments(payload)
        for seq, chunk in enumerate(chunks):
            packet = Packet("unicast", source, target, message_id, seq, len(chunks), chunk)
            self._transmit(source, self.next_hop(source, source, target, seq), packet)
        return message_id

    def broadcast(self, source, payload, method="tree"):
        if self.dirty:
            self._build()
        if method == "unicast":
            for target in self.hosts():
                if target != source:
                    self.send(source, target, payload)
            return
        message_id = next(self.ids)
        chunks = self._fragments(payload)
        for seq, chunk in enumerate(chunks):
            packet = Packet(method, source, None, message_id, seq, len(chunks), chunk)
            if method == "tree":
                for child in self.trees[source].get(source, []):
                    self._transmit(source, child, packet)
            else:
                self.seen.add((source, source, message_id, seq))
                for other in self.neighbors(source):
                    self._transmit(source, other, packet)

    def _store(self, node, packet):
        key = (node, packet.origin, packet.msg_id)
        parts = self.partial.setdefault(key, {})
        parts[packet.seq] = packet.data
        if len(parts) < packet.total:
            return None
        del self.partial[key]
        return b"".join(parts[i] for i in range(packet.total))

    def _deliver_broadcast(self, node, packet):
        data = self._store(node, packet)
        if data is not None and not getattr(self.nodes[node], "is_switch", False):
            self.deliveries.append((self.time, node, packet.kind))
            self.nodes[node].on_broadcast(packet.origin, data)

    def _arrive(self, node, packet):
        if packet.kind == "unicast":
            if packet.dst == node:
                data = self._store(node, packet)
                if data is not None:
                    self.deliveries.append((self.time, node, "unicast"))
                    self.nodes[node].on_message(packet.origin, data)
            else:
                self.capture[node].append(packet)
                self._transmit(node, self.next_hop(node, packet.origin, packet.dst, packet.seq), packet)
        elif packet.kind == "tree":
            self.capture[node].append(packet)
            for child in self.trees[packet.origin].get(node, []):
                self._transmit(node, child, packet)
            self._deliver_broadcast(node, packet)
        elif packet.kind == "flood":
            key = (node, packet.origin, packet.msg_id, packet.seq)
            if key in self.seen:
                return
            self.seen.add(key)
            self.capture[node].append(packet)
            for other in self.neighbors(node):
                if other != packet.prev:
                    self._transmit(node, other, packet)
            self._deliver_broadcast(node, packet)

    def run(self):
        while self.queue:
            at, _, function, args = heapq.heappop(self.queue)
            self.time = max(self.time, at)
            function(*args)
        return self.time

    def snapshot(self):
        return {"time": self.time, "packets": self.tx_packets, "bytes": self.tx_bytes}

    def since(self, snapshot):
        return {
            "time": self.time - snapshot["time"],
            "packets": self.tx_packets - snapshot["packets"],
            "bytes": self.tx_bytes - snapshot["bytes"],
        }

    def reset_link_stats(self):
        for link in self.links.values():
            for key in link.dir_packets:
                link.dir_packets[key] = 0
                link.dir_bytes[key] = 0
            link.packets = 0
            link.bytes = 0

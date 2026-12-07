def fat_tree(network, k, make_host, bandwidth=2000.0, latency=0.05):
    half = k // 2
    core = [f"C{i + 1}" for i in range(half * half)]
    for name in core:
        network.add_switch(name)
    hosts = []
    index = 1
    for pod in range(k):
        aggregation = [f"A{pod + 1}{i + 1}" for i in range(half)]
        edge = [f"E{pod + 1}{i + 1}" for i in range(half)]
        for name in aggregation + edge:
            network.add_switch(name)
        for i, agg in enumerate(aggregation):
            for j in range(half):
                network.add_link(agg, core[i * half + j], bandwidth, latency)
            for e in edge:
                network.add_link(agg, e, bandwidth, latency)
        for e in edge:
            for _ in range(half):
                name = f"H{index}"
                index += 1
                make_host(name)
                network.add_link(e, name, bandwidth, latency)
                hosts.append(name)
    return hosts


def oversubscribed_tree(network, groups, per_group, make_host, bandwidth=2000.0, latency=0.05):
    network.add_switch("R")
    hosts = []
    index = 1
    for g in range(groups):
        edge = f"S{g + 1}"
        network.add_switch(edge)
        network.add_link(edge, "R", bandwidth, latency)
        for _ in range(per_group):
            name = f"H{index}"
            index += 1
            make_host(name)
            network.add_link(edge, name, bandwidth, latency)
            hosts.append(name)
    return hosts

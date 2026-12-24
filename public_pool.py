"""Curated public sources only. Never export configured seeds or service parameters."""
from concurrent.futures import ThreadPoolExecutor
import json
import time
from statistics import median

IPDB = 'https://raw.githubusercontent.com/ymyuuu/IPDB/main/BestCF/bestcfv4.txt'
# Previously published CU selections from WeTest and CleanIP.
RESERVES = """104.17.149.148 162.159.237.132 104.17.128.58 104.17.149.223
104.17.132.218 104.17.146.55 104.17.159.14 104.17.151.7 104.17.136.250
104.17.154.198 172.64.146.82 104.16.29.81 104.19.155.177""".split()


def collect(fetch, upstream, valid):
    def read(url):
        try:
            raw = fetch(url)[1].decode('utf-8-sig')
            if url == IPDB:
                return [s.strip() for s in raw.splitlines()[:32]]
            cf = json.loads(raw)['Cf']
            if not 0 <= time.time() - float(cf['update_time']) <= 72 * 3600:
                return []
            return [ip for group in ('liantong', 'dianxin', 'yidong', 'default')
                    for ip in cf['result'].get(group, [])[:6]]
        except (ValueError, OSError, LookupError, TypeError, AttributeError):
            return []

    with ThreadPoolExecutor(max_workers=2) as pool:
        primary, secondary = pool.map(read, (upstream, IPDB))
    data = [f'{ip}:443' for ip in primary + RESERVES + secondary]
    return list(dict.fromkeys(ep for ep in data if valid(ep)))[:48]


def shortlist(settings, pool, probe):
    samples = {ip: [] for ip in pool}
    with ThreadPoolExecutor(max_workers=6) as executor:
        for _ in range(3):
            for ip, ms in zip(samples, executor.map(lambda ip: probe(settings, ip), samples)):
                if ms is not None:
                    samples[ip].append(ms)
    def cost(ip):
        values = samples[ip]
        return (3 - len(values), median(values) + (max(values) - min(values)) / 2, ip)
    return sorted((ip for ip, data in samples.items() if len(data) >= 2), key=cost)[:20]

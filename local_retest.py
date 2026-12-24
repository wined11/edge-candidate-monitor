"""Run on the user's Windows PC with Clash Verge. No changes to the live core."""
import argparse
import copy
import json
import os
import re
import socket
import subprocess
import tempfile
import time
from concurrent.futures import ThreadPoolExecutor
from ipaddress import IPv4Address
from pathlib import Path
from statistics import median
import yaml
from cloud_probe import valid_endpoint, get_url, UPSTREAM
from public_pool import collect

FEED = 'https://raw.githubusercontent.com/wined11/edge-candidate-monitor/monitor-state/preferred.txt'
SITES = ['https://www.google.com/', 'https://github.com/']
TRACE = 'https://www.cloudflare.com/cdn-cgi/trace'


def request(port, url, expected):
    start = time.monotonic()
    result = subprocess.run(['curl.exe', '-q', '-fsS', '--max-time', '11', '--noproxy', '',
                             '--proxy', f'http://127.0.0.1:{port}', '--compressed',
                             '-A', 'Mozilla/5.0', '-w', '\n%{http_code}', url],
                            capture_output=True, timeout=15, creationflags=subprocess.CREATE_NO_WINDOW)
    data, _, status = result.stdout.rpartition(b'\n')
    if result.returncode or status != b'200':
        return 0
    if url == TRACE:
        ok = b'ip=' + expected.encode('ascii') in data.splitlines()
    else:
        name = b'Google' if url == SITES[0] else b'GitHub'
        ok = re.search(b'<title[^>]*>[^<]{0,200}' + name, data, re.I)
    return round((time.monotonic()-start)*1000) if ok else 0


def score(row):
    values = row['ms']
    if not row['verified'] or len(values) < 4 or not all(values):
        return None
    return round(median(values) + 0.5 * (max(values) - min(values)))


def check(port, ip, expected, reverse):
    row = dict(ip=ip, verified=False, ms=[])
    if not request(port, TRACE, expected):
        return row
    for site in (SITES[::-1] if reverse else SITES):
        row['ms'].append(request(port, site, expected))
        if not row['ms'][-1]:
            return row
    if reverse:
        row['ms'].reverse()
    row['verified'] = True
    return row


def reserve():
    sock = socket.socket()
    sock.bind(('127.0.0.1', 0))
    return sock


def run(args):
    home = Path(os.environ['APPDATA'])/'io.github.clash-verge-rev.clash-verge-rev'
    binary = Path(os.environ['ProgramFiles'])/'Clash Verge'/'verge-mihomo.exe'
    config = yaml.safe_load((home/'clash-verge.yaml').read_text(encoding='utf-8'))
    proxies = config['proxies']
    base = next(p for p in proxies if p.get('server') == args.front and p['type'] == 'vless')
    exit_node = next(p for p in proxies if p['type'] == 'socks5' and p.get('server') == args.exit
                     and p.get('dialer-proxy'))
    if not (valid_endpoint(args.front+':443') and base['port'] == 443 and base['network'] == 'ws'
            and base.get('tls') is True and not base.get('skip-cert-verify')
            and base.get('servername') and base['servername'] == base['ws-opts']['headers']['Host']
            and not base.get('dialer-proxy') and IPv4Address(args.exit).is_global):
        raise ValueError('profile')
    try:
        cloud = get_url(FEED, limit=1024)[1].decode('ascii').splitlines()
    except (OSError, ValueError):
        cloud = []
    local = [str(p.get('server'))+':443' for p in proxies if p['type']=='vless' and p['port']==443]
    raw = [args.front+':443', *cloud, *local, *collect(get_url, UPSTREAM, valid_endpoint)]
    ips = list(dict.fromkeys(x.split(':')[0] for x in raw if x.endswith(':443') and valid_endpoint(x)))[:48]
    print('Cloud rows', len(cloud), 'Unique candidates', len(ips), flush=True)
    cfg = {'mode':'rule','allow-lan':False,'ipv6':False,'tcp-concurrent':True,
           'interface-name':args.interface,'proxies':[], 'listeners':[], 'rules':['MATCH,REJECT']}
    holders = [reserve() for _ in ips]
    ports = [s.getsockname()[1] for s in holders]
    for i, ip in enumerate(ips):
        front = dict(copy.deepcopy(base), name=f'front-{i}', server=ip)
        out = dict(exit_node, name=f'out-{i}')
        out['dialer-proxy'] = front['name']
        cfg['proxies'].extend([front,out])
        cfg['listeners'].append(dict(name=f'local-{i}', listen='127.0.0.1', type='http',
                                     port=ports[i], proxy=out['name']))
    with tempfile.TemporaryDirectory(prefix='edge-local-') as tmp:
        f = Path(tmp)/'test.yaml'
        f.write_text(json.dumps(cfg), encoding='utf8')
        for s in holders:
            s.close()
        proc = subprocess.Popen([str(binary), '-d', tmp, '-f', str(f)], stdout=subprocess.DEVNULL,
                                stderr=subprocess.DEVNULL, creationflags=subprocess.CREATE_NO_WINDOW)
        try:
            for _ in range(50):
                if proc.poll() is not None:
                    raise RuntimeError('core')
                try:
                    with socket.create_connection(('127.0.0.1',ports[-1]),timeout=.15):
                        break
                except OSError:
                    time.sleep(.12)
            else:
                raise RuntimeError('startup')
            f.unlink()
            with ThreadPoolExecutor(max_workers=4) as pool:
                rows = list(pool.map(lambda i:check(ports[i],ips[i],args.exit,i%2),range(len(ips))))
                good = [i for i,r in enumerate(rows) if r['verified']]
                print('First pass', len(good), flush=True)
                def repeat(i):
                    row = rows[i]
                    row['verified'] = False
                    for site in SITES if i%2 else SITES[::-1]:
                        row['ms'].append(request(ports[i],site,args.exit))
                    if not i%2:
                        row['ms'][-2:] = row['ms'][-2:][::-1]
                    row['verified'] = bool(request(ports[i],TRACE,args.exit))
                list(pool.map(repeat,reversed(good)))
        finally:
            proc.terminate()
            proc.wait(timeout=10)
    ranked = sorted([r for r in rows if score(r) is not None],key=score)[:20]
    dest = Path(args.output)
    dest.mkdir(exist_ok=True, parents=True)
    report = {'cloud_count':len(cloud),'measured_at':int(time.time()),'results':rows,'selected':ranked}
    (dest/'results.json').write_text(json.dumps(report, indent=2),encoding='utf8')
    print('Matched exit twice and passed all pages:',len(ranked),flush=True)
    if len(ranked)<15:
        raise SystemExit('Below 15. Retained previous list. See results.json.')
    tmp = dest/'preferred.new'
    tmp.write_text(''.join(r['ip']+':443\n' for r in ranked),encoding='ascii')
    tmp.replace(dest/'preferred.txt')


if __name__=='__main__':
    parser = argparse.ArgumentParser()
    for key in ('front','exit','interface','output'):
        parser.add_argument('--'+key, required=True)
    try:
        run(parser.parse_args())
    except Exception as exc:
        raise SystemExit('Local check stopped safely: '+type(exc).__name__) from None

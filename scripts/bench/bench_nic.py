import socket, time, threading, subprocess, sys, os, json

from pathlib import Path

DUMPCAP = os.environ.get('WIB_DUMPCAP', 'dumpcap')
TSHARK = os.environ.get('WIB_TSHARK', 'tshark')
WLAN = os.environ['WIB_CAPTURE_INTERFACE']
if not os.environ.get('WIB_ADAPTER'):
    sys.exit('Set WIB_ADAPTER to the Windows name of the capture adapter')
BIND_IP = os.environ.get('WIB_BIND_IP', '0.0.0.0')

EXE = str(Path(sys.argv[1]).resolve(strict=True))
PROC_NAME = sys.argv[2]
TAG = sys.argv[3]
DURATION = int(sys.argv[4])
PORT = int(sys.argv[5])

def nic_stats():
    ps = ("$w = Get-NetAdapterStatistics -Name $env:WIB_ADAPTER; "
          "\"$($w.SentBroadcastPackets)|$($w.OutboundDiscardedPackets)\"")
    try:
        r = subprocess.run(['pwsh','-NoProfile','-Command',ps],
                           capture_output=True, text=True, timeout=30)
        p = r.stdout.strip().split('|')
        return {'wlan_bcast': int(p[0]), 'wlan_discard': int(p[1])}
    except Exception as e:
        return {'error': str(e)}

def sample_proc():
    ps = (f"$p = Get-Process -Id {proc.pid} -ErrorAction SilentlyContinue; "
          "if ($p) { \"$($p.CPU)|$($p.WorkingSet64)|$($p.HandleCount)|$($p.PrivateMemorySize64)\" } else { 'DEAD' }")
    try:
        r = subprocess.run(['pwsh','-NoProfile','-Command',ps],
                           capture_output=True, text=True, timeout=30)
        return r.stdout.strip()
    except Exception as e:
        return 'ERR:%s' % e

def parse(v):
    if not v or v == 'DEAD' or v.startswith('ERR'):
        return None
    p = v.split('|')
    return {'cpu': float(p[0]), 'ws': int(p[1]), 'handles': int(p[2]), 'private': int(p[3])}

pcap = "_fb_%s.pcap" % TAG
dstat = "_fb_%s.dstat.txt" % TAG
for f in (pcap, dstat):
    if os.path.exists(f): os.remove(f)

ds = open(dstat, 'w', encoding='utf-8', errors='ignore')
dump = subprocess.Popen([DUMPCAP, '-i', WLAN, '-a', 'duration:%d' % (DURATION + 6), '-w', pcap],
                        stdout=ds, stderr=subprocess.STDOUT)
time.sleep(2.0)

proc = subprocess.Popen([EXE, 'run'], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
time.sleep(2.5)

base_nic = nic_stats()
baseline = sample_proc()

stats = {'sent': 0}
stop = threading.Event()

def sender():
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    s.setsockopt(socket.SOL_SOCKET, socket.SO_BROADCAST, 1)
    s.bind((BIND_IP, 0))
    payload = b'BENCHFINAL' + b'X' * 42
    while not stop.is_set():
        try:
            s.sendto(payload, ('255.255.255.255', PORT))
            stats['sent'] += 1
        except Exception:
            pass
        time.sleep(0.001)
    s.close()

samples = []
def monitor():
    while not stop.is_set():
        time.sleep(5.0)
        samples.append({'t': round(time.time()-t0, 1), 'v': sample_proc()})

t0 = time.time()
threading.Thread(target=sender, daemon=True).start()
threading.Thread(target=monitor, daemon=True).start()
while time.time() - t0 < DURATION:
    time.sleep(0.5)
stop.set()
time.sleep(1.0)

end_nic = nic_stats()
final = sample_proc()
elapsed = time.time() - t0

proc.terminate()
try: proc.wait(timeout=5)
except Exception: proc.kill()
try: dump.wait(timeout=25)
except Exception:
    dump.terminate()
    try: dump.wait(timeout=5)
    except Exception: dump.kill()
ds.close()

# dumpcap 自报统计（仅作对照）
dstatxt = open(dstat, encoding='utf-8', errors='ignore').read()
dcap = None
for line in dstatxt.replace('\r','\n').splitlines():
    if 'received/dropped' in line:
        dcap = line.strip()

r = subprocess.run([TSHARK, '-r', pcap, '-Y', 'udp.port==%d' % PORT,
                    '-T', 'fields', '-e', 'ip.ttl'],
                   capture_output=True, text=True)
pcap_total = sum(1 for l in r.stdout.splitlines() if l.strip())
pcap_ttl1 = sum(1 for l in r.stdout.splitlines() if l.strip() == '1')

sent = stats['sent']
b = parse(baseline)
f = parse(final)
fwd = (end_nic['wlan_bcast'] - base_nic['wlan_bcast']) if 'error' not in base_nic and 'error' not in end_nic else None

res = {
    'tag': TAG, 'exe': EXE, 'proc': PROC_NAME,
    'elapsed_s': round(elapsed, 1),
    'sender_sent': sent,
    'sender_pps': round(sent/elapsed, 1),
    'nic_forwarded': fwd,
    'nic_forward_rate_pct': round(fwd/sent*100, 3) if fwd is not None and sent else None,
    'nic_discarded': (end_nic['wlan_discard'] - base_nic['wlan_discard']) if fwd is not None else None,
    'dumpcap_pcap_packets': pcap_total,
    'dumpcap_ttl1': pcap_ttl1,
    'dumpcap_self_report': dcap,
    'dumpcap_vs_nic_pct': round(pcap_total/fwd*100, 2) if fwd else None,
    'baseline': b, 'final': f,
    'samples': [dict({'t': s['t']}, **(parse(s['v']) or {})) for s in samples],
}
if b and f and fwd:
    res['cpu_delta'] = round(f['cpu'] - b['cpu'], 3)
    res['cpu_single_core_pct'] = round((f['cpu']-b['cpu'])/elapsed*100, 1)
    res['cpu_per_1k_pkts'] = round((f['cpu']-b['cpu'])/max(fwd,1)*1000, 4)
    res['cpu_us_per_pkt'] = round((f['cpu']-b['cpu'])/max(fwd,1)*1e6, 2)
    res['mem_ws_mb'] = round(f['ws']/1048576, 2)
    res['mem_delta_mb'] = round((f['ws']-b['ws'])/1048576, 2)
    res['handle_delta'] = f['handles'] - b['handles']
    res['forwarded_pps'] = round(fwd/elapsed, 1)
outjson = "_fb_%s.json" % TAG
with open(outjson, 'w', encoding='utf-8') as fp:
    json.dump(res, fp, ensure_ascii=False, indent=2)
print(json.dumps({k: v for k, v in res.items() if k != 'samples'}, ensure_ascii=False, indent=2))

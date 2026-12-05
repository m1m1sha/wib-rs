import socket, time, threading, subprocess, sys, os, json

from pathlib import Path

EXE = Path(sys.argv[1]).resolve(strict=True)
BIND_IP = os.environ.get("WIB_BIND_IP", "0.0.0.0")
DURATION = int(sys.argv[2])          # 秒
SENDERS = int(sys.argv[3])           # 并发发送线程
SLEEP = float(sys.argv[4])           # 每包间隔
PROC_NAME = sys.argv[5]              # 进程标签（兼容旧命令行）
PROBE_PORT = int(sys.argv[6]) if len(sys.argv) > 6 else 9997

stats = {'sent':0, 'errors':0}
lock = threading.Lock()
stop_evt = threading.Event()

def sender(idx):
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    try:
        s.setsockopt(socket.SOL_SOCKET, socket.SO_BROADCAST, 1)
        s.bind((BIND_IP, 0))
    except Exception as e:
        with lock: stats['errors'] += 1
        return
    payload = b'BENCHPKT' + bytes([idx]) + b'X' * 48
    while not stop_evt.is_set():
        try:
            s.sendto(payload, ('255.255.255.255', PROBE_PORT))
            with lock: stats['sent'] += 1
        except Exception:
            with lock: stats['errors'] += 1
        if SLEEP > 0:
            time.sleep(SLEEP)
    s.close()

def sample_proc():
    """用 PowerShell 采样进程 CPU/内存/句柄，返回列表"""
    ps = (
        f"$p = Get-Process -Id {proc.pid} -ErrorAction SilentlyContinue; "
        "if ($p) { \"$($p.CPU)|$($p.WorkingSet64)|$($p.HandleCount)|$($p.Threads.Count)|$($p.PrivateMemorySize64)\" } else { 'DEAD' }"
    )
    try:
        r = subprocess.run(['pwsh','-NoProfile','-Command',ps], capture_output=True, text=True, timeout=30)
        return r.stdout.strip()
    except Exception as e:
        return f'ERR:{e}'

# 启动被测进程
proc = subprocess.Popen([EXE, 'run'], stdout=subprocess.PIPE, stderr=subprocess.PIPE, cwd=EXE.parent)
time.sleep(3.0)

baseline = sample_proc()
if baseline == 'DEAD' or baseline.startswith('ERR'):
    print(json.dumps({'error': 'process not running', 'baseline': baseline}))
    proc.kill(); sys.exit(1)

samples = []
def monitor():
    idx = 0
    while not stop_evt.is_set():
        time.sleep(5.0)
        v = sample_proc()
        samples.append({'t': round((time.time()-t0),1), 'v': v})
        idx += 1

t0 = time.time()
threads = [threading.Thread(target=sender, args=(i,), daemon=True) for i in range(SENDERS)]
for t in threads: t.start()

mt = threading.Thread(target=monitor, daemon=True); mt.start()

# 主循环等待
while time.time() - t0 < DURATION:
    time.sleep(1.0)

stop_evt.set()
for t in threads: t.join(timeout=5)
final = sample_proc()
elapsed = time.time() - t0

proc.terminate()
try: proc.wait(timeout=5)
except Exception: proc.kill()

out = proc.stdout.read().decode('utf-8','ignore') if proc.stdout else ''
err = proc.stderr.read().decode('utf-8','ignore') if proc.stderr else ''

def parse(v):
    if not v or v == 'DEAD' or v.startswith('ERR'): return None
    p = v.split('|')
    return {'cpu': float(p[0]), 'ws': int(p[1]), 'handles': int(p[2]), 'threads': int(p[3]), 'private': int(p[4])}

b = parse(baseline); f = parse(final)
result = {
    'proc': PROC_NAME, 'sent': stats['sent'], 'errors': stats['errors'], 'elapsed': round(elapsed,1),
    'pps': round(stats['sent']/elapsed, 1) if elapsed > 0 else 0,
    'baseline': b, 'final': f,
    'samples': [dict({'t': s['t']}, **(parse(s['v']) or {})) for s in samples],
    'stderr_head': err[:600],
}
if b and f:
    result['cpu_delta'] = round(f['cpu'] - b['cpu'], 3)
    result['mem_delta_mb'] = round((f['ws'] - b['ws'])/1048576, 2)
    result['handle_delta'] = f['handles'] - b['handles']
    result['cpu_per_1k'] = round((f['cpu'] - b['cpu']) / max(stats['sent'],1) * 1000, 4)
print(json.dumps(result, ensure_ascii=False))

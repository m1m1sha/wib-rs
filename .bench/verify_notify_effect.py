import ctypes, socket, threading, time, subprocess, json, os
from ctypes import wintypes

class ROW(ctypes.Structure):
    _fields_ = [(n, wintypes.DWORD) for n in (
        "dwForwardDest","dwForwardMask","dwForwardPolicy","dwForwardNextHop",
        "dwForwardIfIndex","dwForwardType","dwForwardProto","dwForwardAge",
        "dwForwardNextHopAS","m1","m2","m3","m4","m5")]

iphlpapi = ctypes.WinDLL("iphlpapi.dll")
IP = lambda s: int.from_bytes(socket.inet_aton(s), "little")

def make_row(hop, ifindex, typ, metric):
    r = ROW()
    r.dwForwardDest = 0xFFFFFFFF
    r.dwForwardMask = 0xFFFFFFFF
    r.dwForwardPolicy = 0
    r.dwForwardNextHop = IP(hop)
    r.dwForwardIfIndex = ifindex
    r.dwForwardType = typ
    r.dwForwardProto = 3   # MIB_IPPROTO_NETMGMT
    r.dwForwardAge = 0
    r.dwForwardNextHopAS = 0
    r.m1 = metric
    return r

def count_broadcast_rows():
    size = wintypes.DWORD(0)
    iphlpapi.GetIpForwardTable(None, ctypes.byref(size), 0)
    buf = ctypes.create_string_buffer(size.value)
    iphlpapi.GetIpForwardTable(buf, ctypes.byref(size), 0)
    num = ctypes.cast(buf, ctypes.POINTER(wintypes.DWORD))[0]
    base = ctypes.addressof(buf) + 4
    out = []
    for i in range(num):
        r = ROW.from_address(base + i * ctypes.sizeof(ROW))
        if r.dwForwardDest == 0xFFFFFFFF and r.dwForwardMask == 0xFFFFFFFF and r.dwForwardType == 3:
            out.append(".".join(str(b) for b in r.dwForwardNextHop.to_bytes(4, "little")))
    return out

def wlan_bcast():
    ps = "Get-NetAdapterStatistics -Name 'WLAN' | Select-Object -ExpandProperty SentBroadcastPackets"
    r = subprocess.run(["pwsh","-NoProfile","-Command",ps], capture_output=True, text=True, timeout=30)
    return int(r.stdout.strip())

# 取本机 WLAN 地址与 ifindex
target_if, target_hop = None, None
size = wintypes.DWORD(0)
iphlpapi.GetIpForwardTable(None, ctypes.byref(size), 0)
buf = ctypes.create_string_buffer(size.value)
iphlpapi.GetIpForwardTable(buf, ctypes.byref(size), 0)
num = ctypes.cast(buf, ctypes.POINTER(wintypes.DWORD))[0]
base = ctypes.addressof(buf) + 4
for i in range(num):
    r = ROW.from_address(base + i * ctypes.sizeof(ROW))
    if r.dwForwardDest == 0xFFFFFFFF and r.dwForwardType == 3:
        hop = ".".join(str(b) for b in r.dwForwardNextHop.to_bytes(4, "little"))
        if hop == "192.168.31.48":
            target_if, target_hop = r.dwForwardIfIndex, hop
if not target_hop:
    print(json.dumps({"error": "未找到 WLAN 广播路由"})); raise SystemExit(1)

venue = make_row(target_hop, target_if, 3, 9999)

proc = subprocess.Popen(["./target/release/wib.exe","run"], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
time.sleep(2.5)

stop = threading.Event(); stats = {"sent":0}
def sender():
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    s.setsockopt(socket.SOL_SOCKET, socket.SO_BROADCAST, 1)
    s.bind(("172.17.112.1", 0))
    pl = b"RCPKT" + b"X"*43
    while not stop.is_set():
        try:
            s.sendto(pl, ("255.255.255.255", 9997)); stats["sent"] += 1
        except Exception: pass
        time.sleep(0.001)
    s.close()

def phase(name, secs):
    b = wlan_bcast(); s0 = stats["sent"]
    stop.clear(); t = threading.Thread(target=sender, daemon=True); t.start()
    time.sleep(secs); stop.set(); t.join(timeout=3)
    time.sleep(0.3)
    a = wlan_bcast(); s1 = stats["sent"]
    sent = s1 - s0; fwd = a - b
    return {"phase": name, "sent": sent, "wlan_bcast": fwd,
            "ratio": round(fwd/max(sent,1), 3), "rows": count_broadcast_rows()}

out = []
out.append(phase("A_baseline", 6))

c1 = iphlpapi.CreateIpForwardEntry(ctypes.byref(venue))
time.sleep(0.5)
out.append(phase("B_after_inject", 6))

c2 = iphlpapi.DeleteIpForwardEntry(ctypes.byref(venue))
time.sleep(0.5)
out.append(phase("C_after_delete", 6))

proc.terminate()
try: proc.wait(timeout=5)
except Exception: proc.kill()

print(json.dumps({
    "target_hop": target_hop, "target_if": target_if,
    "create_rc": c1, "delete_rc": c2,
    "phases": out,
}, ensure_ascii=False, indent=2))

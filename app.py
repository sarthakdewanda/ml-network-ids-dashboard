"""
app.py
Live intrusion-detection dashboard.
"""

from flask import Flask, render_template, jsonify
from collections import deque
from threading import Thread, Lock
import joblib
import pandas as pd

import feature_logic as fl

# ---- config ----
ATTACKER_IP = "192.168.56.101"   # Kali VM
HOST_IP = "192.168.56.1"         # Host-only IP
MAX_EVENTS = 100                 # recent verdicts to keep for the UI

# ---- load model artifacts ----
model = joblib.load("models/rf_model.pkl")
feature_columns = joblib.load("models/feature_columns.pkl")
encoders = joblib.load("models/encoders.pkl")

app = Flask(__name__)

events = deque(maxlen=MAX_EVENTS)   # recent verdicts, newest first
events_lock = Lock()
window = fl.ConnectionWindow()
stats = {"total": 0, "attacks": 0}


def encode_and_predict(feat_dict):
    """Encode categorical fields the same way training did, then predict."""
    row = dict(feat_dict)
    for col in ["protocol_type", "service", "flag"]:
        le = encoders[col]
        val = str(row[col])
        row[col] = le.transform([val])[0] if val in le.classes_ else 0
    X = pd.DataFrame([row])[feature_columns]
    pred = model.predict(X)[0]
    proba = model.predict_proba(X)[0].max()
    return int(pred), float(proba)


def handle_packet(pkt):
    """Called by scapy for each sniffed packet."""
    from scapy.all import IP, TCP, UDP, ICMP

    if IP not in pkt:
        return
    ip = pkt[IP]

    if ip.src != ATTACKER_IP:
        return

    protocol = "tcp"
    dst_port = 0
    src_bytes = len(pkt)
    flags_str = ""
    saw_response = False

    if TCP in pkt:
        protocol = "tcp"
        dst_port = int(pkt[TCP].dport)
        flags_str = str(pkt[TCP].flags)
    elif UDP in pkt:
        protocol = "udp"
        dst_port = int(pkt[UDP].dport)
    elif ICMP in pkt:
        protocol = "icmp"
    else:
        return

    service = fl.port_to_service(dst_port) if protocol != "icmp" else "eco_i"
    flag = fl.tcp_flag_to_nslkdd(flags_str, saw_response) if protocol == "tcp" else "SF"

    window.add(ip.dst, dst_port, service)
    count, srv_count, same_srv_rate, diff_srv_rate = window.stats(ip.dst, service)

    feats = fl.build_feature_dict(
        protocol, service, flag, src_bytes, 0,
        count, srv_count, same_srv_rate, diff_srv_rate,
    )

    pred, conf = encode_and_predict(feats)

    with events_lock:
        stats["total"] += 1
        if pred == 1:
            stats["attacks"] += 1
        events.appendleft({
            "src": ip.src,
            "dst": ip.dst,
            "port": dst_port,
            "protocol": protocol,
            "flag": flag,
            "count": count,
            "verdict": "ATTACK" if pred == 1 else "NORMAL",
            "confidence": round(conf * 100, 1),
        })


def find_interface():
    from scapy.all import conf
    for _, iface_obj in conf.ifaces.items():
        if str(iface_obj.ip) == HOST_IP:
            return iface_obj.name
    return None


def start_sniffer():
    from scapy.all import sniff, IP

    iface = find_interface()
    if iface is None:
        print(f"[!] No interface found with IP {HOST_IP}. Check your host-only IP.")
        return
    print(f"[+] Sniffing on interface '{iface}' for traffic from {ATTACKER_IP}")

    sniff(
        iface=iface,
        prn=handle_packet,
        store=False,
        lfilter=lambda p: IP in p and p[IP].src == ATTACKER_IP,
    )


@app.route("/")
def index():
    return render_template("index.html", host_ip=HOST_IP, attacker_ip=ATTACKER_IP)


@app.route("/api/events")
def api_events():
    with events_lock:
        return jsonify({
            "events": list(events),
            "total": stats["total"],
            "attacks": stats["attacks"],
        })


if __name__ == "__main__":
    t = Thread(target=start_sniffer, daemon=True)
    t.start()
    print(f"Sniffing traffic from {ATTACKER_IP} -> dashboard on http://127.0.0.1:5000")
    app.run(host="127.0.0.1", port=5000, debug=False)

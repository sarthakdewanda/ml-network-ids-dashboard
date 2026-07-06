
# feature_logic.py


from collections import deque
import time

# TCP flag combinations -> NSL-KDD flag codes
def tcp_flag_to_nslkdd(flags_str, saw_response):
    if flags_str == "S" and not saw_response:
        return "S0"    
    if "R" in flags_str:
        return "REJ"    # reset -> connection refused
    if "S" in flags_str and "A" in flags_str:
        return "SF"  
    if saw_response:
        return "SF"
    return "OTH"


# Common destination ports -> NSL-KDD 'service' names
PORT_TO_SERVICE = {
    80: "http", 443: "http_443", 21: "ftp", 20: "ftp_data",
    22: "ssh", 23: "telnet", 25: "smtp", 53: "domain",
    110: "pop_3", 143: "imap4", 3389: "private",
}

def port_to_service(port):
    return PORT_TO_SERVICE.get(port, "private")


class ConnectionWindow:
    def __init__(self, window_seconds=2.0):
        self.window = window_seconds
        self.events = deque()   # each item: (timestamp, dst_ip, dst_port, service)

    def add(self, dst_ip, dst_port, service):
        now = time.time()
        self.events.append((now, dst_ip, dst_port, service))
        self._evict(now)

    def _evict(self, now):
        while self.events and now - self.events[0][0] > self.window:
            self.events.popleft()

    def stats(self, dst_ip, service):
        self._evict(time.time())
        total = len(self.events) or 1
        same_host = [e for e in self.events if e[1] == dst_ip]
        same_srv = [e for e in self.events if e[3] == service]

        count = len(same_host)                       # conns to same host (LIVE)
        srv_count = len(same_srv)                    # conns to same service (LIVE)
        same_srv_rate = len(same_srv) / total        # (LIVE approx)
        diff_srv_rate = 1.0 - same_srv_rate          # (LIVE approx)
        return count, srv_count, round(same_srv_rate, 3), round(diff_srv_rate, 3)


# The exact 40 feature names in the order the model expects.
FEATURE_ORDER = [
    "duration", "protocol_type", "service", "flag", "src_bytes", "dst_bytes",
    "land", "wrong_fragment", "urgent", "hot", "num_failed_logins", "logged_in",
    "num_compromised", "root_shell", "su_attempted", "num_root",
    "num_file_creations", "num_shells", "num_access_files", "is_host_login",
    "is_guest_login", "count", "srv_count", "serror_rate", "srv_serror_rate",
    "rerror_rate", "srv_rerror_rate", "same_srv_rate", "diff_srv_rate",
    "srv_diff_host_rate", "dst_host_count", "dst_host_srv_count",
    "dst_host_same_srv_rate", "dst_host_diff_srv_rate",
    "dst_host_same_src_port_rate", "dst_host_srv_diff_host_rate",
    "dst_host_serror_rate", "dst_host_srv_serror_rate", "dst_host_rerror_rate",
    "dst_host_srv_rerror_rate",
]


def build_feature_dict(protocol, service, flag, src_bytes, dst_bytes,
                       count, srv_count, same_srv_rate, diff_srv_rate):
    """
    Assemble the full 40-feature dict. LIVE features come from the caller;
    everything else uses documented defaults (0 or neutral rates).
    """
    f = {name: 0 for name in FEATURE_ORDER}  # DEFAULT everything to 0

    # --- LIVE features ---
    f["protocol_type"] = protocol
    f["service"] = service
    f["flag"] = flag
    f["src_bytes"] = src_bytes
    f["dst_bytes"] = dst_bytes
    f["count"] = count
    f["srv_count"] = srv_count
    f["same_srv_rate"] = same_srv_rate
    f["diff_srv_rate"] = diff_srv_rate

    # dst_host_* mirror the same-window intuition 
    f["dst_host_count"] = min(count, 255)
    f["dst_host_srv_count"] = min(srv_count, 255)
    f["dst_host_same_srv_rate"] = same_srv_rate
    f["dst_host_diff_srv_rate"] = diff_srv_rate

    # serror_rate reacts to lots of S0 flags 
    if flag == "S0":
        f["serror_rate"] = 1.0
        f["srv_serror_rate"] = 1.0
        f["dst_host_serror_rate"] = 1.0
        f["dst_host_srv_serror_rate"] = 1.0

    return f


# ------------------- self-test -------------------
if __name__ == "__main__":
    print("TEST 1: normal web request (SYN+ACK handshake, single connection)")
    win = ConnectionWindow()
    win.add("192.168.56.1", 80, "http")
    c, sc, ssr, dsr = win.stats("192.168.56.1", "http")
    flag = tcp_flag_to_nslkdd("SA", saw_response=True)
    feats = build_feature_dict("tcp", "http", flag, 300, 1500, c, sc, ssr, dsr)
    print(f"  flag={flag} count={c} serror_rate={feats['serror_rate']} -> expect NORMAL-ish\n")

    print("TEST 2: nmap SYN scan (many S0 conns to many ports, same host)")
    win2 = ConnectionWindow()
    for port in range(20, 60):                    
        win2.add("192.168.56.1", port, port_to_service(port))
    c, sc, ssr, dsr = win2.stats("192.168.56.1", "private")
    flag = tcp_flag_to_nslkdd("S", saw_response=False)
    feats = build_feature_dict("tcp", "private", flag, 0, 0, c, sc, ssr, dsr)
    print(f"  flag={flag} count={c} same_srv_rate={ssr} serror_rate={feats['serror_rate']} -> expect ATTACK\n")

    assert len(feats) == 40, "must be exactly 40 features"
    print("All feature vectors have exactly 40 fields. OK.")

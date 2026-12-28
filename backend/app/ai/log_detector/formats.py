"""The log formats LYNX AI can read, and how a table is turned into model input.

A format is recognised by its column names, so people never have to say what kind of file they have.
Addresses, ports, times and record numbers are deliberately not used: a model that sees them learns
which machines attacked in the lab, not what an attack looks like.
"""

from __future__ import annotations

import re

import numpy as np
import pandas as pd

NORMAL = "normal"

# What each kind of finding is called on screen.
FAMILY_LABELS = {
    "ddos": "Flood from many machines (DDoS)", "dos": "Flood that overloads a service (DoS)", "botnet": "Infected machine controlled from outside (botnet)",
    "scan": "Scanning for weak spots", "brute_force": "Password guessing", "web": "Attack on a website", "intrusion": "Break-in attempt",
    "spoofing": "Traffic being secretly redirected", "ransomware": "Ransomware", "spyware": "Spyware", "trojan": "Trojan",
    "malware": "Malware", "unusual": "Unusual system activity", "sqli": "Database attack (SQL injection)", "xss": "Script attack (XSS)",
}


def _key(name: object) -> str:
    return re.sub(r"[^a-z0-9]+", "", str(name).lower())


_CIC = """Protocol|Flow Duration|Total Fwd Packet|Total Bwd packets|Total Length of Fwd Packet|Total Length of Bwd Packet|Fwd Packet Length Max|Fwd Packet Length Min|Fwd Packet Length Mean|Fwd Packet Length Std|Bwd Packet Length Max|Bwd Packet Length Min|Bwd Packet Length Mean|Bwd Packet Length Std|Flow Bytes/s|Flow Packets/s|Flow IAT Mean|Flow IAT Std|Flow IAT Max|Flow IAT Min|Fwd IAT Total|Fwd IAT Mean|Fwd IAT Std|Fwd IAT Max|Fwd IAT Min|Bwd IAT Total|Bwd IAT Mean|Bwd IAT Std|Bwd IAT Max|Bwd IAT Min|Fwd PSH Flags|Bwd PSH Flags|Fwd URG Flags|Bwd URG Flags|Fwd Header Length|Bwd Header Length|Fwd Packets/s|Bwd Packets/s|Packet Length Min|Packet Length Max|Packet Length Mean|Packet Length Std|Packet Length Variance|FIN Flag Count|SYN Flag Count|RST Flag Count|PSH Flag Count|ACK Flag Count|URG Flag Count|CWR Flag Count|ECE Flag Count|Down/Up Ratio|Average Packet Size|Fwd Segment Size Avg|Bwd Segment Size Avg|Subflow Fwd Packets|Subflow Fwd Bytes|Subflow Bwd Packets|Subflow Bwd Bytes|FWD Init Win Bytes|Bwd Init Win Bytes|Fwd Act Data Pkts|Fwd Seg Size Min|Active Mean|Active Std|Active Max|Active Min|Idle Mean|Idle Std|Idle Max|Idle Min""".split("|")
# Older CICFlowMeter versions use other names for the same measurements.
_CIC_ALIASES = {
    "Total Fwd Packets": "Total Fwd Packet", "Total Backward Packets": "Total Bwd packets",
    "Total Length of Fwd Packets": "Total Length of Fwd Packet", "Total Length of Bwd Packets": "Total Length of Bwd Packet",
    "Min Packet Length": "Packet Length Min", "Max Packet Length": "Packet Length Max", "CWE Flag Count": "CWR Flag Count",
    "Avg Fwd Segment Size": "Fwd Segment Size Avg", "Avg Bwd Segment Size": "Bwd Segment Size Avg",
    "Init_Win_bytes_forward": "FWD Init Win Bytes", "Init_Win_bytes_backward": "Bwd Init Win Bytes",
    "act_data_pkt_fwd": "Fwd Act Data Pkts", "min_seg_size_forward": "Fwd Seg Size Min",
}
_IOT = """Header_Length|Protocol Type|Time_To_Live|Rate|fin_flag_number|syn_flag_number|rst_flag_number|psh_flag_number|ack_flag_number|ece_flag_number|cwr_flag_number|ack_count|syn_count|fin_count|rst_count|HTTP|HTTPS|DNS|Telnet|SMTP|SSH|IRC|TCP|UDP|DHCP|ARP|ICMP|IGMP|IPv|LLC|Tot sum|Min|Max|AVG|Std|Tot size|IAT|Number|Variance""".split("|")
_UNSW = """dur|proto|service|state|spkts|dpkts|sbytes|dbytes|rate|sttl|dttl|sload|dload|sloss|dloss|sinpkt|dinpkt|sjit|djit|swin|stcpb|dtcpb|dwin|tcprtt|synack|ackdat|smean|dmean|trans_depth|response_body_len|ct_srv_src|ct_state_ttl|ct_dst_ltm|ct_src_dport_ltm|ct_dst_sport_ltm|ct_dst_src_ltm|is_ftp_login|ct_ftp_cmd|ct_flw_http_mthd|ct_src_ltm|ct_srv_dst|is_sm_ips_ports""".split("|")
_UNSW_UNUSED = {"stcpb", "dtcpb"}  # random TCP sequence numbers
KDD_COLUMNS = """duration|protocol_type|service|flag|src_bytes|dst_bytes|land|wrong_fragment|urgent|hot|num_failed_logins|logged_in|num_compromised|root_shell|su_attempted|num_root|num_file_creations|num_shells|num_access_files|num_outbound_cmds|is_host_login|is_guest_login|count|srv_count|serror_rate|srv_serror_rate|rerror_rate|srv_rerror_rate|same_srv_rate|diff_srv_rate|srv_diff_host_rate|dst_host_count|dst_host_srv_count|dst_host_same_srv_rate|dst_host_diff_srv_rate|dst_host_same_src_port_rate|dst_host_srv_diff_host_rate|dst_host_serror_rate|dst_host_srv_serror_rate|dst_host_rerror_rate|dst_host_srv_rerror_rate""".split("|")
_HOST = ["processId", "parentProcessId", "userId", "eventId", "argsNum", "returnValue"]

FORMATS: dict[str, dict] = {
    "cic_flow": {"label": "Network traffic", "unit": "connection", "columns": _CIC, "aliases": _CIC_ALIASES, "optional": {"Protocol"}},
    "iot_flow": {"label": "Smart-device traffic", "unit": "traffic sample", "columns": _IOT},
    "unsw_flow": {"label": "Network traffic", "unit": "connection", "columns": [c for c in _UNSW if c not in _UNSW_UNUSED], "categorical": ["proto", "service", "state"]},
    "nsl_kdd": {"label": "Network connections", "unit": "connection", "columns": KDD_COLUMNS, "categorical": ["protocol_type", "service", "flag"]},
    "memory_scan": {"label": "Computer memory scan", "unit": "memory scan", "columns": []},   # columns come from the trained model
    "android_app": {"label": "Android apps", "unit": "app", "columns": []},
    "host_log": {"label": "Server activity log", "unit": "event", "columns": _HOST},
}


def table_columns(fmt: str, bundle: dict | None = None) -> list[str]:
    return (bundle or {}).get("columns") or FORMATS[fmt]["columns"]


def looks_like_kdd_without_header(df: pd.DataFrame) -> bool:
    return df.shape[1] in (41, 42, 43) and str(df.columns[1]).lower() in {"tcp", "udp", "icmp"}


def detect_format(columns: list[object], known: dict[str, list[str]]) -> str | None:
    """The format whose columns are all present (a few that older tools omit may be missing)."""
    have = {_key(c) for c in columns}
    best, size = None, 0
    for fmt, wanted in known.items():
        spec = FORMATS[fmt]
        aliases: dict[str, set[str]] = {}
        for old, new in spec.get("aliases", {}).items():
            aliases.setdefault(new, set()).add(_key(old))
        missing = [c for c in wanted if _key(c) not in have and not aliases.get(c, set()) & have and c not in spec.get("optional", set())]
        if wanted and not missing and len(wanted) > size:
            best, size = fmt, len(wanted)
    return best


def to_matrix(df: pd.DataFrame, fmt: str, columns: list[str], categories: dict[str, list[str]] | None = None) -> np.ndarray:
    """Columns in model order as numbers. Unknown words and unreadable cells become 'missing'."""
    by_key: dict[str, int] = {}
    for i, c in enumerate(df.columns):
        by_key.setdefault(_key(c), i)
    for old, new in FORMATS[fmt].get("aliases", {}).items():
        if _key(old) in by_key:
            by_key.setdefault(_key(new), by_key[_key(old)])
    out = np.full((len(df), len(columns)), np.nan, dtype=np.float32)
    for j, c in enumerate(columns):
        i = by_key.get(_key(c))
        if i is None:
            continue
        s = df.iloc[:, i]
        if categories and c in categories:
            lookup = {v: k for k, v in enumerate(categories[c])}
            out[:, j] = s.astype(str).str.strip().str.lower().map(lookup).to_numpy(dtype=np.float32)
        else:
            v = pd.to_numeric(s, errors="coerce").to_numpy(dtype=np.float64)
            with np.errstate(over="ignore"):
                out[:, j] = np.where(np.isfinite(v) & (np.abs(v) < 1e30), v, np.nan)
    if fmt == "host_log":
        return host_features(out)
    return out


def host_features(x: np.ndarray) -> np.ndarray:
    """Process and user numbers only matter as 'belongs to the system' or not (BETH paper, 2021)."""
    system = lambda a: (np.nan_to_num(a) <= 2).astype(np.float32)  # noqa: E731
    return np.column_stack([
        system(x[:, 0]), system(x[:, 1]), (np.nan_to_num(x[:, 2]) < 1000).astype(np.float32),
        np.nan_to_num(x[:, 3]), np.nan_to_num(x[:, 4]), np.sign(np.nan_to_num(x[:, 5])),
    ]).astype(np.float32)

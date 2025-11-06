"""
批次并发处理：
- 并发：每个批次目录内的小 pcap 并发处理（multiprocessing.Pool）
- 可配置并发度 --jobs（默认 = min(8, CPU 核数)），并支持 --maxtasksperchild 以降低内存泄漏风险
- Suricata 运行信息与输出放在 /tmp/suricata_extract/<原文件名>/run_<ts>_<pid>/ 下，
  并在 /tmp/suricata_extract/<原文件名>/ 下维护一个 latest -> run_* 的符号链接
- 逐条 alert 切片（tshark 优先，失败回退 scapy），写出 /data/data/send/<源文件名>/<同名>.pcap/.json

用法示例：
  # 并发处理全部批次
  python suricata_extract_per_batch.py --jobs 8

  # 仅处理第 1、2、5 批
  python suricata_extract_per_batch.py --batches 1,2,5 --jobs 6
"""

from __future__ import annotations

import argparse
import gzip
import json
import os
import re
import sys
import shutil
import subprocess
import time
import base64
from dataclasses import dataclass
from typing import Any, Dict, Iterator, List, Optional, Tuple
from datetime import datetime
from multiprocessing import Pool, cpu_count

# ---- 实时日志（后台/nohup 也行缓冲输出） ----
try:
    sys.stdout.reconfigure(line_buffering=True)
    sys.stderr.reconfigure(line_buffering=True)
except Exception:
    try:
        sys.stdout = os.fdopen(sys.stdout.fileno(), "w", 1)
        sys.stderr = os.fdopen(sys.stderr.fileno(), "w", 1)
    except Exception:
        pass
try:
    from functools import partial as _p
    print = _p(print, flush=True)  # noqa: A001
except Exception:
    pass
# -------------------------------------------

SEND_ROOT = "/data/data/send"   # 固定输出根目录（按“源文件名”为子目录）

# -------------------- 基础工具 --------------------


def ensure_dir(p: str) -> None:
    os.makedirs(p, exist_ok=True)


def human_safe(s: str, maxlen: int = 100) -> str:
    s = re.sub(r"[^\w\-.]+", "_", s, flags=re.UNICODE)
    return s[:maxlen] if len(s) > maxlen else s


def open_maybe_gz(path: str):
    if path.endswith(".gz"):
        return gzip.open(path, "rt", encoding="utf-8", errors="ignore")
    return open(path, "rt", encoding="utf-8", errors="ignore")


def file_nonempty(path: str) -> bool:
    try:
        return os.path.isfile(path) and os.path.getsize(path) > 0
    except Exception:
        return False


def write_text(path: str, text: str) -> None:
    with open(path, "w", encoding="utf-8") as f:
        f.write(text)


def check_bin(cmd: str) -> Optional[str]:
    candidates = [cmd]
    for d in ("/usr/bin", "/usr/sbin", "/usr/local/bin"):
        candidates.append(os.path.join(d, os.path.basename(cmd)))
    for c in candidates:
        try:
            subprocess.run([c, "-V"], stdout=subprocess.DEVNULL,
                           stderr=subprocess.DEVNULL, check=False)
            return c
        except Exception:
            pass
    return None


def check_tshark() -> Optional[str]:
    for cmd in ("tshark", "/usr/bin/tshark", "/usr/sbin/tshark", "/usr/local/bin/tshark"):
        try:
            subprocess.run([cmd, "-v"], stdout=subprocess.DEVNULL,
                           stderr=subprocess.DEVNULL, check=True)
            return cmd
        except Exception:
            continue
    return None


def parse_suricata_ts(ts: str) -> Optional[float]:
    if not ts:
        return None
    try:
        if ts.endswith("Z"):
            dt = datetime.fromisoformat(ts.replace("Z", "+00:00"))
            return dt.timestamp()
        m = re.match(r"^(.*?)([+\-]\d{2})(\d{2})$", ts)
        if m:
            ts2 = f"{m.group(1)}{m.group(2)}:{m.group(3)}"
            return datetime.fromisoformat(ts2).timestamp()
        for fmt in ("%Y-%m-%dT%H:%M:%S.%f%z", "%Y-%m-%dT%H:%M:%S%z"):
            try:
                return datetime.strptime(ts, fmt).timestamp()
            except Exception:
                pass
    except Exception:
        pass
    return None


def fmt_dur(sec: float) -> str:
    ms = int((sec - int(sec)) * 1000)
    s = int(sec) % 60
    m = (int(sec) // 60) % 60
    h = int(sec) // 3600
    return f"{h:02d}:{m:02d}:{s:02d}.{ms:03d}"


# -------------------- payload(Base64) 清洗 --------------------

_CEF_HTTP_HINT_RE = re.compile(
    r"(?:\bCEF:|HTTP/1\.[01]|\bGET\s+/|\bPOST\s+/|\bUser-Agent:|\bContent-Type:)",
    re.IGNORECASE,
)
_ASCII_TOKEN_RE = re.compile(r"[A-Za-z0-9._-]{4,}")
_TLD_HINT = ("com", "net", "org", "cn", "io", "me", "xyz",
             "top", "info", "biz", "co", "gov", "edu")


def decode_payload_for_sheet(b64s: str) -> str:
    """
    将 Base64 字符串解码为可读文本：
      1) Base64 → bytes
      2) UTF-8 严格解码成功且含 CJK 或 HTTP/CEF 线索 → 走 unicode 清洗返回
      3) 否则走 ASCII 清洗
      4) 对短小、单行的字符串尝试“最佳 token”裁剪
    """
    if not b64s:
        return ""
    b = _b64_to_bytes(b64s)
    if not b:
        return ""
    # 尝试严格 UTF-8
    try:
        u = b.decode("utf-8", errors="strict")
        if _has_cjk(u) or _CEF_HTTP_HINT_RE.search(u):
            return _clean_unicode(u)
    except UnicodeDecodeError:
        pass
    # ASCII 清洗
    cleaned_ascii = _clean_ascii_from_bytes(b)
    if not cleaned_ascii:
        return ""
    return _prefer_single_token_or_full(cleaned_ascii)


def _b64_to_bytes(b64s: str) -> bytes:
    s = re.sub(r"\s+", "", b64s)
    try:
        return base64.b64decode(s, validate=True)
    except Exception:
        try:
            return base64.b64decode(s, validate=False)
        except Exception:
            return b""


def _has_cjk(s: str) -> bool:
    return re.search(r"[\u3400-\u4DBF\u4E00-\u9FFF\uF900-\uFAFF]", s) is not None


def _clean_unicode(u: str) -> str:
    u = u.replace("\r", "\n")
    u = re.sub(r"[\x00-\x08\x0b-\x0c\x0e-\x1f]", "", u)  # 去控制符
    u = re.sub(r"[ \t]+", " ", u)                        # 合并空格/TAB
    u = re.sub(r" *\n+ *", "\n", u)                      # 规范换行
    return u.strip()


def _clean_ascii_from_bytes(b: bytes) -> str:
    if not b:
        return ""
    buf: List[str] = []
    for c in b:
        if c in (10, 13):            # \n 或 \r
            buf.append("\n")
        elif 32 <= c <= 126:         # 可打印 ASCII
            buf.append(chr(c))
        elif c == 9:                 # TAB
            buf.append(" ")
        else:                        # 其他字节 → 空格
            buf.append(" ")
    s = "".join(buf).replace("\r", "\n")
    s = re.sub(r"[ \t\x0b\x0c]+", " ", s)  # 合并空白
    s = re.sub(r" *\n+ *", "\n", s)        # 规范换行
    return s.strip()


def _score_token(tok: str) -> tuple[int, int]:
    low = tok.lower()
    ends = int(any(low.endswith(s) for s in _TLD_HINT)) \
        or int(any(low.endswith("-" + s) for s in _TLD_HINT)) \
        or int(any(low.endswith("." + s) for s in _TLD_HINT))
    return (ends, len(tok))


def _prefer_single_token_or_full(cleaned: str) -> str:
    toks = _ASCII_TOKEN_RE.findall(cleaned)
    if not toks:
        return cleaned
    best = max(toks, key=_score_token)
    # 没有换行、长度接近、token 数量少 → 返回最佳 token（例如域名）
    if "\n" not in cleaned and len(cleaned) <= len(best) + 10 and len(toks) <= 2:
        return best
    return cleaned

# -------------------- Suricata 离线检测（输出到 <tmp_root>/<原文件名>/run_*/） --------------------


def run_suricata_offline(suricata_bin: str, suricata_conf: str, pcap_path: str, run_dir: str, parent_dir: str) -> bool:
    """
    在 run_dir（例如 /tmp/suricata_extract/<原文件名>/run_<ts>_<pid>/）内保留完整运行信息与 Suricata 输出；
    同时将 parent_dir/latest 指向本次 run_dir。
    """
    ensure_dir(run_dir)

    cmd = [suricata_bin, "-c", suricata_conf, "-r", pcap_path, "-l", run_dir]
    write_text(os.path.join(run_dir, "suricata_cmd.txt"), " ".join(cmd))

    start_ts = time.time()
    try:
        p = subprocess.Popen(cmd, stdout=subprocess.PIPE,
                             stderr=subprocess.PIPE, text=True)
        out, err = p.communicate()
        rc = p.returncode
    except Exception as e:
        out, err, rc = "", f"Exception while running suricata: {e!r}", -1
    end_ts = time.time()

    try:
        write_text(os.path.join(run_dir, "suricata_stdout.log"), out or "")
    except Exception:
        pass
    try:
        write_text(os.path.join(run_dir, "suricata_stderr.log"), err or "")
    except Exception:
        pass
    try:
        meta = {
            "pcap": pcap_path,
            "run_dir": run_dir,
            "cmd": cmd,
            "start_epoch": start_ts,
            "end_epoch": end_ts,
            "duration_sec": round(end_ts - start_ts, 3),
            "return_code": rc,
        }
        with open(os.path.join(run_dir, "run_meta.json"), "w", encoding="utf-8") as f:
            json.dump(meta, f, ensure_ascii=False, indent=2)
    except Exception:
        pass

    # 更新 latest 符号链接
    try:
        latest = os.path.join(parent_dir, "latest")
        if os.path.islink(latest) or os.path.exists(latest):
            try:
                os.remove(latest)
            except Exception:
                pass
        os.symlink(run_dir, latest)
    except Exception:
        pass

    return rc in (0, 1)


def find_eve_in_tmp(path: str) -> Optional[str]:
    """
    递归在 path（可能是 <tmp_root>/<原文件名>/ 或 run_* 子目录）下寻找 eve.json / eve.json.gz
    """
    p = os.path.join(path, "eve.json")
    if file_nonempty(p):
        return p
    p_gz = os.path.join(path, "eve.json.gz")
    if file_nonempty(p_gz):
        return p_gz
    found = []
    for root, _, files in os.walk(path):
        for fn in files:
            if fn in ("eve.json", "eve.json.gz"):
                fp = os.path.join(root, fn)
                if file_nonempty(fp):
                    found.append(fp)
    found.sort(key=lambda x: (not x.endswith(".json"), x))
    return found[0] if found else None

# -------------------- Alert 结构与解析 --------------------


@dataclass
class Alert:
    idx: int
    timestamp_epoch: Optional[float]
    proto: str
    src: str
    sport: Optional[int]
    dst: str
    dport: Optional[int]
    sid: Optional[str]
    signature: Optional[str]
    category: Optional[str]
    flow_id: Optional[str]
    community_id: Optional[str]
    pcap_cnt: Optional[int]
    raw_json: Dict[str, Any]


def iter_alert_records(eve_path: str) -> Iterator[Alert]:
    i = 0
    with open_maybe_gz(eve_path) as f:
        for line in f:
            line = line.strip()
            if not line:
                continue
            try:
                j = json.loads(line)
            except Exception:
                continue
            if j.get("event_type") != "alert":
                continue
            i += 1
            ts = j.get("timestamp")
            proto = (j.get("proto") or "").upper()
            src = j.get("src_ip") or ""
            dst = j.get("dest_ip") or j.get(
                "dst_ip") or j.get("destination_ip") or ""
            sport = j.get("src_port") or j.get("sport")
            dport = j.get("dest_port") or j.get("dst_port") or j.get("dport")
            try:
                sport = int(sport) if sport is not None else None
            except Exception:
                sport = None
            try:
                dport = int(dport) if dport is not None else None
            except Exception:
                dport = None
            blk = j.get("alert") or {}
            sid = None
            for k in ("signature_id", "sid", "rule_id"):
                if k in blk:
                    sid = str(blk.get(k))
                    break
            yield Alert(
                idx=i,
                timestamp_epoch=parse_suricata_ts(ts),
                proto=proto,
                src=src,
                sport=sport,
                dst=dst,
                dport=dport,
                sid=sid,
                signature=blk.get("signature"),
                category=blk.get("category"),
                flow_id=str(j.get("flow_id")) if j.get(
                    "flow_id") is not None else None,
                community_id=j.get("community_id"),
                pcap_cnt=int(j.get("pcap_cnt")) if j.get(
                    "pcap_cnt") is not None else None,
                raw_json=j,
            )

# -------------------- 命名规则 --------------------


def build_out_name(alert: Alert, src_prefix: Optional[str] = None) -> str:
    parts = [
        f"{alert.idx:06d}",
        alert.proto or "UNK",
        alert.src or "src",
        str(alert.sport) if alert.sport is not None else "p",
        alert.dst or "dst",
        str(alert.dport) if alert.dport is not None else "p",
    ]
    if alert.sid:
        parts.append(f"sid-{human_safe(alert.sid, 20)}")
    if alert.flow_id:
        parts.append(f"flow-{human_safe(alert.flow_id, 24)}")
    elif alert.community_id:
        parts.append(f"cid-{human_safe(alert.community_id, 32)}")
    suffix = "_".join(parts) + ".pcap"
    # 需要像：<小pcap去扩展名>_pcap-<原后缀>.pcap
    if src_prefix:
        return f"{human_safe(src_prefix)}_pcap-{suffix}"
    return suffix

# -------------------- tshark 精准切片 --------------------


def tshark_get_stream_by_frame(tshark: str, pcap: str, frame_no: int, proto: str) -> Optional[int]:
    if proto.upper() not in ("TCP", "UDP"):
        return None
    field = "tcp.stream" if proto.upper() == "TCP" else "udp.stream"
    try:
        out = subprocess.check_output(
            [tshark, "-r", pcap, "-Y",
                f"frame.number == {frame_no}", "-T", "fields", "-e", field],
            stderr=subprocess.DEVNULL, text=True
        ).strip()
        if not out:
            return None
        return int(out.splitlines()[0].strip())
    except Exception:
        return None


def tshark_find_stream_by_tuple_and_time(tshark: str, pcap: str, alert: Alert, win_sec: int) -> Optional[int]:
    if alert.proto not in ("TCP", "UDP"):
        return None
    field = "tcp" if alert.proto == "TCP" else "udp"
    time_filter = ""
    if alert.timestamp_epoch is not None:
        t0 = alert.timestamp_epoch - win_sec
        t1 = alert.timestamp_epoch + win_sec
        time_filter = f"(frame.time_epoch >= {t0:.6f} && frame.time_epoch <= {t1:.6f})"
    tuples = [
        (alert.src, alert.sport, alert.dst, alert.dport),
        (alert.dst, alert.dport, alert.src, alert.sport),
    ]
    for s_ip, s_pt, d_ip, d_pt in tuples:
        basic = []
        if s_ip:
            basic.append(f"(ip.src == {s_ip} || ipv6.src == {s_ip})")
        if d_ip:
            basic.append(f"(ip.dst == {d_ip} || ipv6.dst == {d_ip})")
        if s_pt is not None:
            basic.append(f"{field}.srcport == {s_pt}")
        if d_pt is not None:
            basic.append(f"{field}.dstport == {d_pt}")
        parts = [f"({' && '.join(basic)})"] if basic else []
        if time_filter:
            parts.append(time_filter)
        display = " && ".join(parts) if parts else field
        try:
            out = subprocess.check_output(
                [tshark, "-r", pcap, "-Y", display, "-T",
                    "fields", "-e", f"{field}.stream", "-c", "1"],
                stderr=subprocess.DEVNULL, text=True
            ).strip()
            if out:
                return int(out.splitlines()[0].strip())
        except Exception:
            continue
    return None


def tshark_dump_stream(tshark: str, pcap: str, out_pcap: str, proto: str, stream_id: int) -> bool:
    field = "tcp" if proto.upper() == "TCP" else "udp"
    display = f"{field}.stream == {stream_id}"
    try:
        subprocess.check_call([tshark, "-r", pcap, "-Y", display, "-w", out_pcap],
                              stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        return file_nonempty(out_pcap)
    except Exception:
        return False


def tshark_dump_frame_window(tshark: str, pcap: str, out_pcap: str, center_no: int, radius_before: int = 200, radius_after: int = 400) -> bool:
    lo = max(1, center_no - radius_before)
    hi = center_no + radius_after
    display = f"frame.number >= {lo} && frame.number <= {hi}"
    try:
        subprocess.check_call([tshark, "-r", pcap, "-Y", display, "-w", out_pcap],
                              stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        return file_nonempty(out_pcap)
    except Exception:
        return False


def tshark_dump_tuple_time(tshark: str, pcap: str, out_pcap: str, alert: Alert, win_sec: int) -> bool:
    if alert.proto not in ("TCP", "UDP", "ICMP"):
        # 允许非 TCP/UDP 用 IP 对 + 时间窗兜底
        pass
    proto = (alert.proto or "").lower()
    field = "tcp" if proto == "tcp" else ("udp" if proto == "udp" else None)
    basic = []
    if alert.src:
        basic.append(f"(ip.src == {alert.src} || ipv6.src == {alert.src})")
    if alert.dst:
        basic.append(f"(ip.dst == {alert.dst} || ipv6.dst == {alert.dst})")
    if field and alert.sport is not None:
        basic.append(f"{field}.srcport == {alert.sport}")
    if field and alert.dport is not None:
        basic.append(f"{field}.dstport == {alert.dport}")
    # 反向也兜一下
    reverse = []
    if alert.dst:
        reverse.append(f"(ip.src == {alert.dst} || ipv6.src == {alert.dst})")
    if alert.src:
        reverse.append(f"(ip.dst == {alert.src} || ipv6.dst == {alert.src})")
    if field and alert.dport is not None:
        reverse.append(f"{field}.srcport == {alert.dport}")
    if field and alert.sport is not None:
        reverse.append(f"{field}.dstport == {alert.sport}")

    parts = [f"({' && '.join(basic)})"] if basic else []
    rparts = [f"({' && '.join(reverse)})"] if reverse else []
    # 时间窗
    if alert.timestamp_epoch is not None:
        t0 = alert.timestamp_epoch - win_sec
        t1 = alert.timestamp_epoch + win_sec
        tfilter = f"(frame.time_epoch >= {t0:.6f} && frame.time_epoch <= {t1:.6f})"
        parts.append(tfilter)
        rparts.append(tfilter)

    display = " || ".join(
        [p for p in [" && ".join(parts), " && ".join(rparts)] if p])
    if not display:
        return False
    try:
        subprocess.check_call([tshark, "-r", pcap, "-Y", display, "-w", out_pcap],
                              stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        return file_nonempty(out_pcap)
    except Exception:
        return False


# -------------------- Scapy 回退 --------------------
def scapy_export_tuple(pcap: str, alert: Alert, out_pcap: str) -> bool:
    try:
        from scapy.all import PcapReader, PcapWriter, IP, IPv6, TCP, UDP
    except Exception:
        return False

    want_proto = alert.proto.upper() if alert.proto else ""
    ends_sorted = sorted(
        [(alert.src, alert.sport), (alert.dst, alert.dport)],
        key=lambda x: (x[0], x[1] if x[1] is not None else -1)
    )

    def pkt_key(pkt):
        ip_layer = pkt.getlayer(IP) or pkt.getlayer(IPv6)
        if ip_layer is None:
            return None
        if want_proto == "TCP" and TCP in pkt:
            sport = int(pkt[TCP].sport)
            dport = int(pkt[TCP].dport)
            proto = "TCP"
        elif want_proto == "UDP" and UDP in pkt:
            sport = int(pkt[UDP].sport)
            dport = int(pkt[UDP].dport)
            proto = "UDP"
        else:
            return ("IPPAIR", (str(ip_layer.src), None), (str(ip_layer.dst), None))
        a = (str(ip_layer.src), sport)
        b = (str(ip_layer.dst), dport)
        es = sorted([a, b], key=lambda x: (
            x[0], x[1] if x[1] is not None else -1))
        return (proto, tuple(es[0]), tuple(es[1]))

    target_keys = {
        ("TCP", tuple(ends_sorted[0]), tuple(ends_sorted[1])),
        ("IPPAIR", (alert.src, None), (alert.dst, None)),
        ("IPPAIR", (alert.dst, None), (alert.src, None)),
    }

    matched = 0
    with PcapReader(pcap) as r, PcapWriter(out_pcap, append=False, sync=True) as w:
        for pkt in r:
            k = pkt_key(pkt)
            if not k:
                continue
            if k in target_keys:
                w.write(pkt)
                matched += 1

    if matched == 0:
        try:
            os.remove(out_pcap)
        except Exception:
            pass
        return False
    return True

# -------------------- JSON 映射（含 alarmLevel） --------------------


def map_alert_json(alert: Alert, out_pcap_filename: str) -> Dict[str, Any]:
    j = alert.raw_json
    ts_epoch = parse_suricata_ts(j.get("timestamp"))
    alarm_time = int(ts_epoch) if ts_epoch is not None else None
    blk = j.get("alert") or {}
    dst_ip = j.get("dest_ip") or j.get("dst_ip") or j.get("destination_ip")
    dst_port = j.get("dest_port") or j.get("dst_port") or j.get("dport")
    base_no_ext = os.path.splitext(out_pcap_filename)[0]

    level_map = {0: "危急", 1: "高危", 2: "中危", 3: "低危"}
    sev_raw = blk.get("severity")
    try:
        sev = int(sev_raw)
    except Exception:
        sev = None
    alarm_level = level_map.get(sev, None)

    # 使用清洗逻辑处理 Suricata 的 Base64 payload
    payload_b64 = j.get("payload") or ""
    payload_clean = decode_payload_for_sheet(
        payload_b64) if payload_b64 else ""
    return {
        "alarmId": base_no_ext,
        "alarmEngine": "suricata",
        "alarmCompany": "国能态势感知",
        "alarmArea": "下发场站",
        "alarmName": blk.get("signature"),
        "alarmType": blk.get("category"),
        "alarmDesc": blk.get("signature"),
        "alarmLevel": alarm_level,
        "ruleId": blk.get("signature_id"),
        "ruleName": blk.get("signature"),
        "ruleDesc": blk.get("signature"),
        "alarmTime": alarm_time,
        "transportProtocol": j.get("proto"),
        "applicationProtocol": j.get("app_proto"),
        "srcIp": j.get("src_ip"),
        "srcPort": j.get("src_port"),
        "dstIp": dst_ip,
        "dstPort": dst_port,
        "payload": payload_clean,
        "dataRaw": out_pcap_filename,
    }

# -------------------- 单个小 pcap 处理（worker 入口） --------------------


def process_one_pcap(pcap_path: str, tmp_root: str, suricata_bin: str, suricata_conf: str,
                     tshark: Optional[str], win_sec: int, seq: int, total: int) -> Dict[str, Any]:
    t0 = time.monotonic()

    # 解析源文件名（符号链接真实指向）
    real_path = os.path.realpath(pcap_path)
    src_base = os.path.basename(real_path)
    src_stem = os.path.splitext(src_base)[0]   # 作为命名前缀
    out_dir = os.path.join(SEND_ROOT, src_base)
    ensure_dir(out_dir)

    # 运行目录：<tmp_root>/<原文件名>/run_<ts>_<pid>/
    parent_dir = os.path.join(tmp_root, src_base)
    ensure_dir(parent_dir)
    run_dir = os.path.join(
        parent_dir, f"run_{int(time.time()*1000)}_{os.getpid()}")
    ensure_dir(run_dir)

    logs: List[str] = []
    logs.append(f"[开始] 第 {seq}/{total} 个：{src_base}")

    per_total = per_ok = per_fail = 0

    # 1) Suricata 离线检测（输出到 run_dir）
    if not run_suricata_offline(suricata_bin, suricata_conf, pcap_path, run_dir, parent_dir):
        elapsed = time.monotonic() - t0
        logs.append(
            f"[跳过] Suricata 离线检测失败：{src_base}。运行信息见：{run_dir}。用时 {fmt_dur(elapsed)}（第 {seq}/{total} 个）")
        return dict(pcap=src_base, out_dir=out_dir, alerts=0, ok=0, fail=0,
                    suricata_ok=False, eve_found=False, elapsed_sec=elapsed, log="\n".join(logs))

    # 2) 找 eve.json（先在 run_dir，找不到再回退到 parent_dir 递归搜索）
    eve_path = find_eve_in_tmp(run_dir) or find_eve_in_tmp(parent_dir)
    if not eve_path:
        elapsed = time.monotonic() - t0
        logs.append(
            f"[跳过] 未找到 eve.json：{src_base}。运行信息见：{run_dir}。用时 {fmt_dur(elapsed)}（第 {seq}/{total} 个）")
        return dict(pcap=src_base, out_dir=out_dir, alerts=0, ok=0, fail=0,
                    suricata_ok=True, eve_found=False, elapsed_sec=elapsed, log="\n".join(logs))

    # 3) 逐告警切片 + JSON 映射（输出到 /data/data/send/<原文件名>/）
    def process_alert(alert: Alert) -> bool:
        out_name = build_out_name(alert, src_prefix=src_stem)
        out_pcap = os.path.join(out_dir, out_name)

        success = False
        fail_reason: list[str] = []

        # ① 对 TCP/UDP，优先“帧号→stream→按stream切流”
        if tshark and alert.proto in ("TCP", "UDP"):
            stream_id = None
            if alert.pcap_cnt is not None:
                stream_id = tshark_get_stream_by_frame(
                    tshark, pcap_path, alert.pcap_cnt, alert.proto)
            if stream_id is not None:
                success = tshark_dump_stream(
                    tshark, pcap_path, out_pcap, alert.proto, stream_id)
            if not success:
                fail_reason.append("stream-dump")

        # ② 不论什么协议：若有 pcap_cnt 且前面未成功，直接按“触发帧窗口”兜底
        if not success and tshark and alert.pcap_cnt is not None:
            if tshark_dump_frame_window(tshark, pcap_path, out_pcap, alert.pcap_cnt):
                success = True
            else:
                fail_reason.append("frame-window")

        # ③ 不论什么协议：再退一步，用“时间窗 +（五元组或地址对）”导出
        if not success and tshark:
            if tshark_dump_tuple_time(tshark, pcap_path, out_pcap, alert, win_sec):
                success = True
            else:
                fail_reason.append("tuple-time")

        # ④ 最终回退：Scapy 依据五元组/地址对导出（非 TCP/UDP 同样支持）
        if not success:
            if scapy_export_tuple(pcap_path, alert, out_pcap):
                success = True
            else:
                fail_reason.append("scapy")

        # ⑤ 兜底：至少给单帧证据（触发帧），防止只剩 JSON
        if not success and tshark and alert.pcap_cnt is not None:
            if tshark_dump_frame_window(tshark, pcap_path, out_pcap, alert.pcap_cnt, radius_before=0, radius_after=0):
                success = True
            else:
                fail_reason.append("single-frame")

        out_json = os.path.splitext(out_pcap)[0] + ".json"
        mapped = map_alert_json(alert, os.path.basename(out_pcap))
        try:
            with open(out_json, "w", encoding="utf-8") as jf:
                json.dump(mapped, jf, ensure_ascii=False)
                jf.write("\n")
            logs.append(f"[保存] JSON -> {out_json}")
        except Exception:
            logs.append(f"[警告] JSON 写入失败 -> {out_json}")

        if success and file_nonempty(out_pcap):
            logs.append(f"[保存] PCAP -> {out_pcap}")
        else:
            if os.path.exists(out_pcap) and os.path.getsize(out_pcap) == 0:
                try:
                    os.remove(out_pcap)
                except Exception:
                    pass
            logs.append(
                f"[警告] 未能导出 PCAP（原因：{','.join(fail_reason) or 'unknown'}） -> {out_name}")
        return success

    for alert in iter_alert_records(eve_path):
        per_total += 1
        if process_alert(alert):
            per_ok += 1
        else:
            per_fail += 1

    elapsed = time.monotonic() - t0
    logs.append(
        f"[完成] {src_base}: 告警共 {per_total} 条，导出成功 {per_ok} 条，失败 {per_fail} 条。输出目录：{out_dir}；Suricata运行信息：{run_dir}。用时 {fmt_dur(elapsed)}（第 {seq}/{total} 个）"
    )
    return dict(pcap=src_base, out_dir=out_dir, alerts=per_total, ok=per_ok, fail=per_fail,
                suricata_ok=True, eve_found=True, elapsed_sec=elapsed, log="\n".join(logs))

# 为 Pool 提供可 picklable 的任务入口


def process_one_pcap_worker(task: Dict[str, Any]) -> Dict[str, Any]:
    return process_one_pcap(
        pcap_path=task["pcap_path"],
        tmp_root=task["tmp_root"],
        suricata_bin=task["suricata_bin"],
        suricata_conf=task["suricata_conf"],
        tshark=task["tshark"],
        win_sec=task["win_sec"],
        seq=task["seq"],
        total=task["total"],
    )

# -------------------- 批目录扫描 --------------------


def list_numeric_subdirs(root: str) -> List[str]:
    try:
        entries = [os.path.join(root, d) for d in os.listdir(root)]
    except FileNotFoundError:
        return []
    subs = [d for d in entries if os.path.isdir(
        d) and os.path.basename(d).isdigit()]
    subs.sort(key=lambda p: int(os.path.basename(p)))
    return subs


def scan_batch_pcaps(batch_dir: str) -> List[str]:
    out: List[str] = []
    try:
        for fn in os.listdir(batch_dir):
            lf = fn.lower()
            if lf.endswith(".pcap") or lf.endswith(".pcapng"):
                out.append(os.path.join(batch_dir, fn))
    except FileNotFoundError:
        pass
    out.sort()
    return out

# -------------------- 主函数（按批次并发处理） --------------------


def main():
    ap = argparse.ArgumentParser(
        description="按批次目录并发处理：Suricata 离线检测（运行信息到 /tmp/suricata_extract/<原文件名>/run_*） + 会话切片 + JSON 映射"
    )
    ap.add_argument("--check-root", default="/data/data/check",
                    help="批次根目录（包含 1/2/... 子目录）")
    ap.add_argument("--batches", default="all",
                    help='要处理的批次号，逗号分隔，如 "1,2,5"；或 "all"（默认）')
    ap.add_argument("--tmp-root", default="/tmp/suricata_extract",
                    help="Suricata 临时根目录（默认 /tmp/suricata_extract；最终目录为 <tmp-root>/<原文件名>/run_*）")
    ap.add_argument("--suricata-bin",
                    default="/usr/bin/suricata", help="Suricata 可执行路径")
    ap.add_argument("--suricata-conf",
                    default="/etc/suricata/suricata.yaml", help="Suricata 配置文件路径")
    ap.add_argument("--win", type=int, default=120,
                    help="按告警时间定位 stream 的窗口（秒）")
    ap.add_argument("--jobs", type=int, default=max(1,
                    min(cpu_count() or 2, 8)), help="并发进程数，默认=min(8, CPU核数)")
    ap.add_argument("--maxtasksperchild", type=int,
                    default=20, help="子进程处理多少个任务后重启，默认20")
    args = ap.parse_args()

    # 校验 Suricata
    suricata_bin = check_bin(args.suricata_bin) or args.suricata_bin
    try:
        subprocess.run([suricata_bin, "-V"], stdout=subprocess.DEVNULL,
                       stderr=subprocess.DEVNULL, check=False)
    except Exception:
        print(f"[错误] Suricata 无法执行：{suricata_bin}")
        sys.exit(2)

    # 检测 tshark（可选）
    tshark = check_tshark()
    if tshark:
        print(f"[信息] 检测到 tshark：{tshark}（启用会话精准切片）")
    else:
        print("[警告] 未检测到 tshark，将使用 Scapy 回退方案（按 5-tuple 导出）。")

    ensure_dir(SEND_ROOT)
    ensure_dir(args.tmp_root)

    # 解析批次列表
    if args.batches.strip().lower() == "all":
        batch_dirs = list_numeric_subdirs(args.check_root)
        if not batch_dirs and os.path.isdir(args.check_root):
            batch_dirs = [args.check_root]
    else:
        wants = []
        for tok in args.batches.split(","):
            tok = tok.strip()
            if tok.isdigit():
                wants.append(int(tok))
        if not wants:
            print("[错误] --batches 未提供有效批次号")
            sys.exit(2)
        batch_dirs = [os.path.join(args.check_root, str(n))
                      for n in sorted(set(wants)) if n >= 0]

    if not batch_dirs:
        print(f"[提示] 未在 {args.check_root} 下找到任何批次目录。")
        return

    grand_alerts = grand_ok = grand_fail = 0
    grand_suricata_fail = 0
    grand_eve_missing = 0
    grand_files = 0
    t_all = time.monotonic()

    for b_idx, bdir in enumerate(batch_dirs, start=1):
        pcaps = scan_batch_pcaps(bdir)
        total_pcaps = len(pcaps)
        grand_files += total_pcaps
        print(
            f"\n========== 批次 {os.path.basename(bdir)}（{b_idx}/{len(batch_dirs)}）==========")
        print(f"[批信息] 目录：{bdir} ，小 pcap 数：{total_pcaps}")
        if total_pcaps == 0:
            continue

        # 构造任务
        tasks = [{
            "pcap_path": pcap,
            "tmp_root": args.tmp_root,
            "suricata_bin": suricata_bin,
            "suricata_conf": args.suricata_conf,
            "tshark": tshark,
            "win_sec": max(1, int(args.win)),
            "seq": i + 1,
            "total": total_pcaps,
        } for i, pcap in enumerate(pcaps)]

        jobs = max(1, int(args.jobs))
        m = max(1, int(args.maxtasksperchild))
        chunksize = max(1, len(tasks) // (jobs * 4) or 1)
        print(f"[并发] jobs={jobs}, maxtasksperchild={m}, chunksize={chunksize}")

        batch_alerts = batch_ok = batch_fail = 0
        batch_suricata_fail = 0
        batch_eve_missing = 0
        done = 0
        t0 = time.monotonic()

        try:
            with Pool(processes=jobs, maxtasksperchild=m) as pool:
                for res in pool.imap_unordered(process_one_pcap_worker, tasks, chunksize=chunksize):
                    done += 1
                    if res.get("log"):
                        print(res["log"])
                    if not res.get("suricata_ok"):
                        batch_suricata_fail += 1
                    elif not res.get("eve_found"):
                        batch_eve_missing += 1
                    batch_alerts += int(res.get("alerts", 0))
                    batch_ok += int(res.get("ok", 0))
                    batch_fail += int(res.get("fail", 0))
                    if done % max(1, total_pcaps // 20) == 0 or done == total_pcaps:
                        print(
                            f"[批进度] {done}/{total_pcaps} 完成。累计：告警 {batch_alerts}，成功 {batch_ok}，失败 {batch_fail}。")
        except KeyboardInterrupt:
            print("\n[中断] 收到 Ctrl-C，正在退出…")
            sys.exit(1)

        dt = time.monotonic() - t0
        print(f"[批总结] 批次 {os.path.basename(bdir)}：pcap={total_pcaps}，Suricata失败={batch_suricata_fail}，缺少eve={batch_eve_missing}，"
              f"告警={batch_alerts}，成功={batch_ok}，失败={batch_fail}；用时 {fmt_dur(dt)}")

        # 汇总到全局
        grand_suricata_fail += batch_suricata_fail
        grand_eve_missing += batch_eve_missing
        grand_alerts += batch_alerts
        grand_ok += batch_ok
        grand_fail += batch_fail

    dt_all = time.monotonic() - t_all
    print("\n====== 全局统计（所有选定批次） ======")
    print(f"批次数: {len(batch_dirs)}，小 pcap 总数: {grand_files}")
    print(
        f"Suricata 失败: {grand_suricata_fail}, 缺少 eve.json: {grand_eve_missing}")
    print(f"告警总数: {grand_alerts}，导出成功: {grand_ok}，失败: {grand_fail}")
    print(f"总耗时: {fmt_dur(dt_all)}")


if __name__ == "__main__":
    main()

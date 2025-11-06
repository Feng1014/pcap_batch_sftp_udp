"""
两阶段预筛脚本（用Suricata快筛；可选前置tcpdump BPF超快预筛）
- 扫描 /data/data/101GB 下所有 .pcap/.pcapng
- 用 Suricata 离线跑，统计 alert 条数
- 仅对有 alert 的 pcap，按 300/批放到 /data/data/check/{1,2,...}
- 默认创建符号链接，避免复制巨量数据

依赖：suricata (>=4.x)，可选：tcpdump
环境：Python 3.8+（已在 3.9 场景考虑）
"""

from __future__ import annotations
import argparse
import concurrent.futures as cf
import gzip
import hashlib
import json
import math
import os
import shutil
import signal
import subprocess
import sys
import tempfile
import time
from pathlib import Path
from typing import Iterable, List, Optional, Tuple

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


def find_pcaps(root: str) -> List[str]:
    out: List[str] = []
    for r, _, fs in os.walk(root):
        for fn in fs:
            lf = fn.lower()
            if lf.endswith(".pcap") or lf.endswith(".pcapng"):
                out.append(os.path.join(r, fn))
    out.sort()
    return out


def run_cmd(cmd: List[str], timeout: int) -> Tuple[int, str, str]:
    """运行外部命令；超时杀整个进程组；返回 (rc, stdout, stderr)"""
    with subprocess.Popen(
        cmd,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        start_new_session=True,
    ) as p:
        try:
            out, err = p.communicate(timeout=timeout)
            return p.returncode, out.decode("utf-8", "ignore"), err.decode("utf-8", "ignore")
        except subprocess.TimeoutExpired:
            try:
                os.killpg(p.pid, signal.SIGKILL)
            except Exception:
                try:
                    p.kill()
                except Exception:
                    pass
            return 124, "", "timeout"


def bpf_quick_match(tcpdump_bin: str, pcap: str, bpf: str, timeout: int) -> bool:
    """
    用 tcpdump 做极快预筛：匹配到 1 条就停。
    实现：tcpdump -r pcap -c 1 -nn <bpf>
    返回：True=有匹配；False=无匹配或出错
    """
    if not tcpdump_bin or not bpf:
        return True  # 未配置BPF则直接认为通过，交给Suricata筛
    cmd = [tcpdump_bin, "-r", pcap, "-c", "1", "-nn"]
    # 注意：BPF 需放在命令最后
    cmd += [bpf]
    rc, out, err = run_cmd(cmd, timeout)
    # 匹配到 1 条时 tcpdump 退出 rc=0，stdout 至少有1行
    return rc == 0 and (out.strip() != "")


def find_eve_files(eve_dir: str) -> List[str]:
    if not os.path.isdir(eve_dir):
        return []
    out: List[str] = []
    for fn in os.listdir(eve_dir):
        if fn.startswith("eve") and (fn.endswith(".json") or fn.endswith(".json.gz")):
            out.append(os.path.join(eve_dir, fn))
    out.sort()
    return out


def count_alerts_in_eve(paths: List[str]) -> int:
    cnt = 0
    for p in paths:
        try:
            if p.endswith(".gz"):
                f = gzip.open(p, "rt", encoding="utf-8", errors="ignore")
            else:
                f = open(p, "r", encoding="utf-8", errors="ignore")
            with f:
                for line in f:
                    # 尽量快：先粗匹配字符串，加速路径；必要时再解析JSON
                    if '"event_type":"alert"' in line:
                        cnt += 1
        except Exception:
            # 读取异常忽略
            pass
    return cnt


def suricata_scan_one(
    pcap: str,
    suri_bin: str,
    suri_conf: str,
    rules_file: Optional[str],
    timeout: int,
    work_root: str,
) -> Tuple[str, int, Optional[str]]:
    """
    跑 suricata -r <pcap> 快速离线，统计 alert 条数。
    返回：(pcap, alert_count, error_msg)
    """
    # 为该 pcap 准备独立工作目录
    h = hashlib.sha1(pcap.encode("utf-8", "ignore")).hexdigest()[:16]
    eve_dir = os.path.join(work_root, f"pref_{h}")
    os.makedirs(eve_dir, exist_ok=True)

    cmd = [suri_bin, "-k", "none", "-r", pcap, "-l", eve_dir, "-c", suri_conf]
    if rules_file:
        cmd += ["-S", rules_file]

    rc, out, err = run_cmd(cmd, timeout)
    if rc not in (0, 1):  # suricata 离线正常返回码常见为 0/1（1=有警告/统计）
        return pcap, 0, f"suricata_rc={rc}: {err.strip()[:180]}"

    eve_paths = find_eve_files(eve_dir)
    alerts = count_alerts_in_eve(eve_paths)
    return pcap, alerts, None


def worker_task(
    pcap: str,
    bpf: Optional[str],
    tcpdump_bin: Optional[str],
    suri_bin: str,
    suri_conf: str,
    rules_file: Optional[str],
    timeout: int,
    bpf_timeout: int,
    work_root: str,
) -> Tuple[str, int, Optional[str]]:
    try:
        if bpf:
            ok = bpf_quick_match(tcpdump_bin or "tcpdump",
                                 pcap, bpf, bpf_timeout)
            if not ok:
                return pcap, 0, None  # 预筛不过，直接认为无告警
        return suricata_scan_one(pcap, suri_bin, suri_conf, rules_file, timeout, work_root)
    except Exception as e:
        return pcap, 0, f"exception: {e!r}"


def group_selected(
    selected: List[Tuple[str, int]],
    out_root: str,
    batch_size: int,
    link_mode: str = "symlink",
) -> List[Tuple[str, int, str]]:
    """
    按 batch_size 分桶，把有告警的 pcap 放入 out_root/{1,2,...}。
    返回 [(pcap, alerts, target_path), ...]
    """
    os.makedirs(out_root, exist_ok=True)
    placed: List[Tuple[str, int, str]] = []
    for idx, (pcap, alerts) in enumerate(selected, start=1):
        batch_no = (idx - 1) // batch_size + 1
        batch_dir = os.path.join(out_root, str(batch_no))
        os.makedirs(batch_dir, exist_ok=True)
        # 避免重名：加顺序前缀
        dst = os.path.join(batch_dir, f"{idx:05d}__{os.path.basename(pcap)}")
        if os.path.exists(dst) or os.path.lexists(dst):
            # 极少数碰撞，继续加 hash
            stem = f"{idx:05d}__{hashlib.sha1(pcap.encode()).hexdigest()[:8]}__{os.path.basename(pcap)}"
            dst = os.path.join(batch_dir, stem)

        if link_mode == "symlink":
            try:
                # 如果已经存在同名 symlink，检查目标并保持幂等性
                if os.path.lexists(dst):
                    try:
                        cur = os.readlink(dst)
                        if os.path.abspath(cur) == os.path.abspath(pcap):
                            # 已正确链接，跳过
                            placed.append((pcap, alerts, dst))
                            continue
                        else:
                            # 移除旧链接或文件后重建
                            try:
                                os.remove(dst)
                            except Exception:
                                pass
                    except OSError:
                        # 不是 symlink，尝试移除再创建
                        try:
                            if os.path.isdir(dst) and not os.path.islink(dst):
                                shutil.rmtree(dst)
                            else:
                                os.remove(dst)
                        except Exception:
                            pass
                os.symlink(pcap, dst)
            except FileExistsError:
                pass
        elif link_mode == "copy":
            shutil.copy2(pcap, dst)
        elif link_mode == "move":
            shutil.move(pcap, dst)
        else:
            raise ValueError(f"unknown link_mode: {link_mode}")

        placed.append((pcap, alerts, dst))
    return placed


def save_state(state_path: str, data: dict) -> None:
    tmp = state_path + ".tmp"
    with open(tmp, "w", encoding="utf-8") as f:
        json.dump(data, f, ensure_ascii=False, indent=2)
    os.replace(tmp, state_path)


def load_state(state_path: str) -> dict:
    try:
        with open(state_path, "r", encoding="utf-8") as f:
            return json.load(f)
    except Exception:
        return {}


def main():
    ap = argparse.ArgumentParser(description="Suricata 预筛 -> 有告警pcap分桶脚本")
    ap.add_argument("--src", default="/data/data/101GB", help="源PCAP根目录")
    ap.add_argument("--out", default="/data/data/check",
                    help="有告警pcap输出根目录（会建1/2/...子目录）")
    ap.add_argument("--batch-size", type=int,
                    default=300, help="每批多少个PCAP（默认300）")  # <- 修改点：默认300
    ap.add_argument("--workers", type=int, default=max(1,
                    os.cpu_count() or 4), help="并发扫描进程数（默认CPU核数）")
    ap.add_argument("--suri-bin", default="suricata", help="suricata 可执行路径")
    ap.add_argument(
        "--suri-conf", default="/etc/suricata/suricata.yaml", help="suricata 配置yaml")
    ap.add_argument("--rules-file", default=None, help="可选：仅用于快筛的一小撮高价值规则（-S）")
    ap.add_argument("--timeout", type=int, default=300,
                    help="每个PCAP suricata最大执行秒数（默认300s）")
    ap.add_argument("--bpf", default=None,
                    help="可选：tcpdump BPF 预筛表达式（匹配到1包才用Suricata）")
    ap.add_argument("--bpf-timeout", type=int,
                    default=5, help="BPF预筛的最大秒数（默认5s）")
    ap.add_argument("--tcpdump-bin", default="tcpdump", help="tcpdump路径")
    ap.add_argument("--work-root", default="/tmp/suri_prefilter",
                    help="Suricata输出临时根目录")
    ap.add_argument("--link-mode", choices=["symlink", "copy",
                    "move"], default="symlink", help="落盘方式（默认symlink）")
    ap.add_argument("--resume", action="store_true",
                    help="断点续跑：读取/写入 out/prefilter_state.json")
    # 修复：内部用 args.keep_tmp，避免 args.keep-tmp 语法错误
    ap.add_argument("--keep-tmp", action="store_true", dest="keep_tmp",
                    help="保留每个PCAP的Suricata输出目录（调试用）")
    args = ap.parse_args()

    t0 = time.time()
    os.makedirs(args.work_root, exist_ok=True)
    # 确保 out 目录存在，便于 save_state/load_state
    os.makedirs(args.out, exist_ok=True)
    state_path = os.path.join(args.out, "prefilter_state.json")
    state = load_state(state_path) if args.resume else {}

    pcaps = find_pcaps(args.src)
    total = len(pcaps)
    print(
        f"[开始快筛] 根目录 {args.src}，总计 {total} 个 pcap；并发 {args.workers}；落盘 {args.out}")

    # 跳过已处理
    todo = [p for p in pcaps if state.get(p) is None]
    print(f"[进度] 需处理 {len(todo)} 个（已缓存 {total - len(todo)} 个结果）")

    selected: List[Tuple[str, int]] = []
    errors: List[Tuple[str, str]] = []
    done = 0

    def _one(pcap: str) -> Tuple[str, int, Optional[str]]:
        return worker_task(
            pcap=pcap,
            bpf=args.bpf,
            tcpdump_bin=args.tcpdump_bin,
            suri_bin=args.suri_bin,
            suri_conf=args.suri_conf,
            rules_file=args.rules_file,
            timeout=args.timeout,
            bpf_timeout=args.bpf_timeout,
            work_root=args.work_root,
        )

    with cf.ThreadPoolExecutor(max_workers=args.workers) as ex:
        for pcap, alerts, err in ex.map(_one, todo):
            state[pcap] = {"alerts": alerts, "error": err}
            done += 1
            if alerts > 0:
                selected.append((pcap, alerts))
            if err:
                errors.append((pcap, err))
            if done % 200 == 0:
                print(f"[进度] {done}/{len(todo)} 已完成；当前有告警 {len(selected)} 个")
                if args.resume:
                    save_state(state_path, state)

    # 汇总（包含缓存结果）
    if not todo:
        for p, v in state.items():
            if v and v.get("alerts", 0) > 0:
                selected.append((p, v["alerts"]))

    selected.sort(key=lambda x: (-x[1], x[0]))  # 先按告警数降序，便于优先处理命中多的
    print(f"[结果] 共有 {len(selected)} 个 pcap 出现告警（占比 {len(selected)}/{total}）")

    # 分桶落盘（每 batch-size 个文件一目录：out/1, out/2, ...）
    placed = group_selected(
        selected, args.out, args.batch_size, link_mode=args.link_mode)

    # 写 manifest
    os.makedirs(args.out, exist_ok=True)
    manifest = {
        "src": args.src,
        "out": args.out,
        "batch_size": args.batch_size,
        "total_pcaps": total,
        "selected_with_alerts": len(selected),
        "link_mode": args.link_mode,
        "generated_at": time.strftime("%Y-%m-%d %H:%M:%S"),
        "items": [{"pcap": p, "alerts": a, "dest": d} for p, a, d in placed],
        "errors": [{"pcap": p, "error": e} for p, e in errors],
    }
    with open(os.path.join(args.out, "manifest.json"), "w", encoding="utf-8") as f:
        json.dump(manifest, f, ensure_ascii=False, indent=2)

    if args.resume:
        save_state(state_path, state)

    # 清理临时目录（可选保留）
    if not args.keep_tmp:
        try:
            shutil.rmtree(args.work_root)
        except Exception:
            pass

    print(
        f"[完成] 用时 {time.time() - t0:.1f}s；输出批目录位于：{args.out}/1, {args.out}/2, ...")
    print(
        f"[提示] 你可以用 pcap_batch_sftp_udp 的 --src-dir 指向 {args.out}（或其中某个子目录）进行“深扫”")
    if errors:
        print(
            f"[注意] 有 {len(errors)} 个文件在快筛阶段异常，已记录到 manifest.json 的 errors 字段。")


if __name__ == "__main__":
    main()

#!/usr/bin/env python3
"""交付前实测脚本（纯标准库）：

1. **大量落选组的内存开销**：通过 HTTP 灌入许多「不同签名、单实例」的报告
   （这些组在 min_processes=2 下全部落选），对比查询进程/被测服务的内存，
   并直接在进程内对 `app.grouping.build_groups` 做 tracemalloc 测量：
   门槛模式 vs 全量模式分别生成响应时保留的峰值内存。
2. **查询中改表的并发一致性**：一边持续 `GET /api/groups?min_processes=2`，
   一边并发提交更高 revision 的装载表；校验每次响应内部
   「分组 / 报告明细 / 装载表修订号」同源自洽，且门槛判断用的实例集合
   与报告明细一致，不出现半新半旧状态。

用法：
    python3 -I scripts/load_probe.py http://127.0.0.1:8000
    python3 -I scripts/load_probe.py http://127.0.0.1:8000 --keep   # 保留灌入数据
退出码 0 = 全部校验通过。
"""
from __future__ import annotations

import json
import os
import resource
import statistics
import sys
import threading
import time
import tracemalloc
import urllib.error
import urllib.request
import uuid
from typing import Any, Dict, List, Optional, Tuple

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from app.grouping import LoadTable, build_groups  # noqa: E402

BASE = "http://127.0.0.1:8000"
for _arg in sys.argv[1:]:
    if _arg.startswith("http"):
        BASE = _arg.rstrip("/")

RUN = time.strftime("%Y%m%d%H%M%S") + "-" + uuid.uuid4().hex[:6]

# 落选组规模：每组 1 份报告、1 个实例、12 帧，签名互不相同。
DROPPED_GROUPS = 2000
FRAMES_PER_REPORT = 12
HOT_GROUPS = 2
HOT_INSTANCES = 3
HOT_REPORTS_PER_GROUP = 6


def call(method: str, path: str, body: Optional[dict] = None,
         timeout: float = 60.0) -> Tuple[int, Any]:
    data = json.dumps(body).encode() if body is not None else None
    headers = {"Accept": "application/json"}
    if data is not None:
        headers["Content-Type"] = "application/json"
    req = urllib.request.Request(BASE + path, data=data, headers=headers, method=method)
    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            raw = resp.read().decode()
            return resp.status, (json.loads(raw) if raw else None)
    except urllib.error.HTTPError as exc:
        return exc.code, json.loads(exc.read().decode() or "{}")


def module(build_id: str, base: int, size: int, name: str) -> dict:
    """HTTP 提交用的模块（地址用十六进制字符串）。"""
    return {"name": name, "build_id": build_id, "base": hex(base),
            "start": hex(base), "end": hex(base + size)}


def imodule(build_id: str, base: int, size: int, name: str) -> dict:
    """进程内 LoadTable 用的模块（地址用 int）。"""
    return {"name": name, "build_id": build_id, "base": base,
            "start": base, "end": base + size}


def post_map(pid: str, rev: int, modules: List[dict]) -> Tuple[int, Any]:
    return call("POST", "/api/maps", {"process_start_id": pid, "revision": rev, "modules": modules})


def post_report(rid: str, pid: str, frames: List[int]) -> Tuple[int, Any]:
    return call("POST", "/api/reports", {"report_id": rid, "process_start_id": pid,
                                         "frames": [hex(f) for f in frames]})


def rss_kb() -> int:
    """当前进程 RSS（Linux /proc/self/statm）；取不到时用 resource。"""
    try:
        with open("/proc/self/status", "r", encoding="ascii") as fh:
            for line in fh:
                if line.startswith("VmRSS:"):
                    return int(line.split()[1])
    except OSError:
        pass
    return resource.getrusage(resource.RUSAGE_SELF).ru_maxrss


# ---------------------------------------------------------------------------
# 1. 进程内 tracemalloc：门槛模式 vs 全量模式
# ---------------------------------------------------------------------------

def in_process_memory_probe() -> None:
    print("\n=== 1a. 进程内 tracemalloc：构造 N 个单实例落选组 ===")
    n = DROPPED_GROUPS
    base = 0x700000000000
    build = "ab" * 20

    table = LoadTable.from_payload("P-HOT", 1, [
        imodule(build, base, 0x4000000, "app"),
        imodule("cd" * 20, base + 0x4000000, 0x4000000, "libc.so.6"),
    ])
    tables = {"P-HOT": table}

    reports: List[Dict[str, Any]] = []
    # 落选组：每份报告的 app 帧偏移都不同（签名互不相同），只有一个进程实例。
    for i in range(n):
        offsets = [i] + list(range(0x100 + i, 0x100 + i + FRAMES_PER_REPORT - 1))
        reports.append({
            "report_id": f"D-{i:05d}",
            "process_start_id": "P-HOT",
            "frames": [base + off for off in offsets],
            "content_hash": f"h{i}",
        })
    # 少量达标组（每个组 3 个进程实例、各 6 份报告），用于验证入选组照常带逐帧明细。
    hot_frames = {
        "H1": [base + 0x1000, base + 0x4000000 + 0x10],
        "H2": [base + 0x2000, base + 0x4000000 + 0x20],
    }
    for gname, frames in hot_frames.items():
        for inst in range(HOT_INSTANCES):
            pid = f"P-{gname}-{inst}"
            tables[pid] = LoadTable.from_payload(pid, 1, [
                imodule(build, base, 0x4000000, "app"),
                imodule("cd" * 20, base + 0x4000000, 0x4000000, "libc.so.6"),
            ])
            for k in range(HOT_REPORTS_PER_GROUP):
                reports.append({
                    "report_id": f"{gname}-{inst}-{k}",
                    "process_start_id": pid,
                    "frames": list(frames),
                    "content_hash": f"{gname}{inst}{k}",
                })

    def measure(mode: str) -> Tuple[int, int, int]:
        tracemalloc.start()
        tracemalloc.reset_peak()
        before = tracemalloc.get_traced_memory()[0]
        if mode == "threshold":
            result = build_groups(lambda: iter(reports), tables, min_processes=2)
            groups, unresolved = len(result["groups"]), len(result["unresolved"])
            kept_reports = sum(g["report_count"] for g in result["groups"])
        else:
            result = build_groups(reports, tables)
            groups, unresolved = len(result["groups"]), len(result["unresolved"])
            kept_reports = sum(g["report_count"] for g in result["groups"])
        peak = tracemalloc.get_traced_memory()[1]
        tracemalloc.stop()
        result.clear()
        result = None
        return peak - before, groups, unresolved, kept_reports

    peak_thr, groups_thr, unr_thr, kept_thr = measure("threshold")
    peak_full, groups_full, unr_full, kept_full = measure("full")
    print(f"  输入：落选组 {n} 个（各 {FRAMES_PER_REPORT} 帧、1 实例）+ {HOT_GROUPS} 个达标组（各 {HOT_INSTANCES} 实例）")
    print(f"  门槛模式 min_processes=2：返回组={groups_thr}、清单报告数={kept_thr}、"
          f"unresolved={unr_thr}、净峰值内存≈{peak_thr/1024:.1f} KiB")
    print(f"  全量模式（省略门槛）：返回组={groups_full}、清单报告数={kept_full}、"
          f"unresolved={unr_full}、净峰值内存≈{peak_full/1024:.1f} KiB")
    ratio = (peak_full / peak_thr) if peak_thr else float("inf")
    print(f"  全量模式峰值 / 门槛模式峰值 ≈ {ratio:.1f}x")
    print("  说明：tracemalloc 只统计 Python 对象分配；门槛模式第一遍不构造逐帧字典，"
          "因此落选组只留下 组键+计数+至多 min_processes 个实例标识。")


# ---------------------------------------------------------------------------
# 2. HTTP 灌入落选组 + 服务响应/进程内存对比
# ---------------------------------------------------------------------------

def http_fill_probe() -> None:
    print(f"\n=== 1b. 通过 HTTP 灌入 {DROPPED_GROUPS} 个单实例落选组 + "
          f"{HOT_GROUPS} 个 {HOT_INSTANCES} 实例达标组 ===")
    app_base = 0x700000000000
    build = "ab" * 20 + RUN[-4:]
    hot_frames = {"L-H1": 0x1000, "L-H2": 0x2000}

    # 达标组：每个组 3 个进程实例、各 2 份报告；同一实例内报告内容不完全相同也无妨，
    # 只要签名（Build ID+偏移）一致即可归组。
    for gname, off in hot_frames.items():
        for inst in range(HOT_INSTANCES):
            hpid = f"LOAD-{gname}-{RUN}-P{inst}"
            status, _ = post_map(hpid, 1, [
                module(build, app_base, 0x8000000, "app"),
                module("cd" * 20 + RUN[-4:], app_base + 0x8000000, 0x8000000, "libc.so.6"),
            ])
            assert status == 201, status
            for k in range(2):
                status, _ = post_report(f"LOAD-{gname}-{RUN}-{inst}-{k}", hpid,
                                        [app_base + off, app_base + 0x8000000 + 0x10 + off])
                assert status == 201, status

    pid = f"LOAD-P-{RUN}"
    status, _ = post_map(pid, 1, [
        module(build, app_base, 0x8000000, "app"),
        module("cd" * 20 + RUN[-4:], app_base + 0x8000000, 0x8000000, "libc.so.6"),
    ])
    assert status == 201, status
    t0 = time.time()
    ok = 0
    for i in range(DROPPED_GROUPS):
        offsets = [i] + list(range(0x100 + i, 0x100 + i + FRAMES_PER_REPORT - 1))
        status, _ = post_report(f"LOAD-R-{RUN}-{i:05d}", pid, [app_base + o for o in offsets])
        if status == 201:
            ok += 1
    elapsed = time.time() - t0
    print(f"  写入 {ok}/{DROPPED_GROUPS} 份落选组报告，耗时 {elapsed:.1f}s（{ok/elapsed:.0f} 份/秒）")

    # 全量查询：服务需要为每个组生成逐帧明细
    status, full = call("GET", "/api/groups", timeout=120)
    assert status == 200
    full_bytes = len(json.dumps(full))
    # 门槛查询：落选组不生成逐帧明细
    status, thr = call("GET", "/api/groups?min_processes=2", timeout=120)
    assert status == 200
    # 去掉整份响应里的空白差异，只看有效载荷
    thr_bytes = len(json.dumps(thr))
    loaded_kept = [g for g in thr.get("groups", [])
                   if any(r["report_id"].startswith(f"LOAD-{n}-{RUN}") for r in g["reports"]
                          for n in hot_frames)]
    recovered = sum(1 for g in thr.get("groups", [])
                    if any(r["report_id"].startswith(f"LOAD-R-{RUN}") for r in g["reports"]))
    print(f"  全量响应大小 = {full_bytes/1024/1024:.2f} MiB，含 {len(full.get('groups', []))} 组")
    print(f"  门槛响应大小 = {thr_bytes/1024/1024:.2f} MiB，含 {len(thr.get('groups', []))} 组"
          f"（本轮 {HOT_GROUPS} 个达标组入选：{len(loaded_kept)}；落选组出现在响应里：{recovered} 个，应为 0）")
    print(f"  响应体缩减 ≈ {100*(1-thr_bytes/full_bytes):.2f}%")
    assert recovered == 0
    assert len(loaded_kept) == HOT_GROUPS, loaded_kept
    for g in loaded_kept:
        assert g["process_count"] == HOT_INSTANCES
        assert g["report_count"] == HOT_INSTANCES * 2
        assert all("resolved_frames" in r for r in g["reports"])
    # 全库口径不变
    assert thr["summary"]["reports_total"] == full["summary"]["reports_total"]
    assert thr["summary"]["resolved_reports"] == full["summary"]["resolved_reports"]
    assert thr["summary"]["groups_total"] == full["summary"]["groups_total"]


# ---------------------------------------------------------------------------
# 3. 查询中并发改表：同源自洽
# ---------------------------------------------------------------------------

def response_self_consistent(resp: dict) -> Tuple[bool, str]:
    """校验一次门槛响应的门槛判断、报告明细、修订号来自同一状态。"""
    s = resp.get("summary", {})
    groups = resp.get("groups", [])
    unresolved = resp.get("unresolved", [])
    snap = resp.get("snapshot", {})
    thumbs = resp.get("min_processes")
    problems: List[str] = []
    revisions = snap.get("current_map_revisions", {})
    for g in groups:
        if g["report_count"] != len(g["reports"]):
            problems.append(f"{g['group_id']} count!=len")
        if g["process_count"] < thumbs:
            problems.append(f"{g['group_id']} process_count<threshold")
        for r in g["reports"]:
            pairs = [[f["build_id"], f["offset"]] for f in r["resolved_frames"]]
            sig = [[f["build_id"], f["offset"]] for f in g["signature"]]
            if pairs != sig:
                problems.append(f"{r['report_id']} frames!=signature")
            if r["table_revision"] is None:
                problems.append(f"{r['report_id']} no revision")
            if revisions.get(r["process_start_id"]) != r["table_revision"]:
                problems.append(
                    f"{r['report_id']} rev{r['table_revision']} != snapshot "
                    f"rev{revisions.get(r['process_start_id'])}")
    for u in unresolved:
        if u.get("table_revision") is not None and \
                revisions.get(u["process_start_id"]) != u["table_revision"]:
            problems.append(f"{u['report_id']} unresolved rev != snapshot")
    if len(unresolved) != s.get("unresolved_reports"):
        problems.append("unresolved count mismatch")
    if s.get("reports_total") != s.get("resolved_reports", 0) + s.get("unresolved_reports", 0):
        problems.append("summary totals mismatch")
    if snap.get("reports_total") != s.get("reports_total"):
        problems.append("snapshot reports != summary reports")
    return (not problems), "; ".join(problems[:5])


def concurrent_map_change_probe() -> None:
    print("\n=== 2. 查询中并发改表（装载表修订号推进）× 门槛查询 ===")
    app_base = 0x710000000000
    build = "ef" * 20
    hot = [f"CONC-{RUN}-P{i}" for i in range(HOT_INSTANCES)]
    # rev1：app 区间只在 app_base 之后；报告地址都在 [base, base+0x40) 内。
    for inst, pid in enumerate(hot):
        status, _ = post_map(pid, 1, [
            module(build, app_base, 0x8000000, "app"),
            module("cd" * 20 + RUN[-4:], app_base + 0x8000000, 0x8000000, "libc.so.6"),
        ])
        assert status == 201, status
        for k in range(4):
            rid = f"CONC-{RUN}-{inst}-{k}"
            # 同一进程的 4 份报告使用相同逻辑偏移；rev1 下越界 → 定位不全，
            # rev>=2 新表基址左移后覆盖该地址 → 可定位并归入同一签名组。
            status, _ = post_report(rid, pid, [app_base + 0x20])
            assert status == 201, status

    stop = threading.Event()
    errors: List[str] = []
    samples = 0
    rev_seen: List[int] = []
    samples_lock = threading.Lock()

    def reader() -> None:
        nonlocal samples
        while not stop.is_set():
            try:
                status, resp = call("GET", "/api/groups?min_processes=2", timeout=30)
                if status != 200:
                    errors.append(f"query status={status}")
                    continue
                ok, why = response_self_consistent(resp)
                if not ok:
                    errors.append(why)
                # 每次读到的热进程当前修订应是一个已提交过的合法值（1..11）
                for pid in hot:
                    rev = resp.get("snapshot", {}).get("current_map_revisions", {}).get(pid)
                    if rev is None or not (1 <= rev <= 11):
                        errors.append(f"invalid snapshot rev {rev} for {pid}")
                with samples_lock:
                    samples += 1
                    # 记录热进程 P0 在本次查询中看到的当前修订
                    rev_seen.append(resp["snapshot"]["current_map_revisions"].get(hot[0]))
                time.sleep(0.0)
            except Exception as exc:  # noqa: BLE001
                errors.append(f"query exception {exc!r}")

    def writer() -> None:
        for rev in range(2, 12):
            for pid in hot:
                # 每推进一版，app 基址左移 0x10（libc 基址保持不变），
                # 只改变 app 帧的模块内偏移，从而逐步让报告移组。
                status, _ = post_map(pid, rev, [
                    module(build, app_base - rev * 0x10, 0x8000000, "app"),
                    module("cd" * 20 + RUN[-4:], app_base + 0x8000000, 0x8000000, "libc.so.6"),
                ])
                if status != 201:
                    errors.append(f"map rev{rev} {pid} status={status}")
            time.sleep(0.002)

    reader_threads = [threading.Thread(target=reader, daemon=True) for _ in range(3)]
    writer_thread = threading.Thread(target=writer)
    for t in reader_threads:
        t.start()
    writer_thread.start()
    writer_thread.join()
    stop.set()
    for t in reader_threads:
        t.join(timeout=5)

    status, final = call("GET", "/api/groups?min_processes=2", timeout=30)
    ok, why = response_self_consistent(final)
    final_groups, final_unresolved, _ = scoped(final, f"CONC-{RUN}-")
    distinct_revs = sorted({r for r in rev_seen if r is not None})
    print(f"  并发读写期间完成门槛查询 {samples} 次（3 个读线程 vs 1 个写线程，共 {3*10} 次改表）")
    print(f"  读到的热进程当前修订取值共 {len(distinct_revs)} 种：{distinct_revs}")
    print("  每次响应都做同源校验：count==清单、实例数≥门槛、逐帧==签名、"
          "报告/未定位帧的 table_revision 必须等于快照中的当前修订、summary 合计")
    print(f"  校验错误数 = {len(errors)}；最终响应自洽 = {ok}")
    if errors:
        print("  示例错误：", errors[:3])
    final_revs = final["snapshot"]["current_map_revisions"]
    print(f"  最终各热进程当前修订：{ {pid: final_revs.get(pid) for pid in hot} }")
    print(f"  最终本轮视图：groups={len(final_groups)}、"
          f"count={[g['report_count'] for g in final_groups]}、"
          f"instances={[g['process_count'] for g in final_groups]}、"
          f"unresolved={len(final_unresolved)}")
    assert not errors, errors[:5]
    assert ok, why
    # 最终 rev11：base' = app_base - 0xb0，报告地址在 [app_base+0x10, app_base+0x40)，
    # 相对基址偏移在 0xc0..0xef 内 → 全部定位成功；12 份报告 3 个实例 → 同一组达标
    assert final_groups and final_groups[0]["report_count"] == 12, final_groups
    assert final_groups[0]["process_count"] == HOT_INSTANCES
    assert final_unresolved == []


def scoped(resp: dict, prefix: str) -> Tuple[List[dict], List[dict], dict]:
    groups = []
    for g in resp.get("groups", []):
        mine = [r for r in g.get("reports", []) if r["report_id"].startswith(prefix)]
        if mine:
            gg = dict(g, reports=mine, report_count=len(mine),
                      process_count=len({r["process_start_id"] for r in mine}))
            groups.append(gg)
    unresolved = [u for u in resp.get("unresolved", []) if u["report_id"].startswith(prefix)]
    return groups, unresolved, {}


def main() -> int:
    print(f"目标服务: {BASE}；本轮 RUN={RUN}")
    status, health = call("GET", "/healthz")
    if status != 200:
        print(f"服务不可用: status={status}")
        return 2

    in_process_memory_probe()
    http_fill_probe()
    concurrent_map_change_probe()
    print("\nLOAD-PROBE RESULT: PASS")
    return 0


if __name__ == "__main__":
    sys.exit(main())

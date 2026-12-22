"""Read the private network acceptance sheet locally. Never echo input text."""
import csv
import math
import statistics
import sys
from collections import Counter, defaultdict
from pathlib import Path

FLAGS = ["双方在线", "授权有效", "认证", "接听", "首帧显示", "动态画面", "断线恢复", "资源释放"]
FIELDS = ["手机平台", "场景", "预期", "关键证据", "轮次", "系统版本", "构建", "拨号",
          *FLAGS, "首帧毫秒", "恢复毫秒", "失败分类", "实际证据（脱敏）"]
FAILURES = ("不可达", "离线", "忙线", "拒绝", "权限", "认证", "协商", "超时", "无画面", "断线", "其他")


def require(value):
    if not value:
        raise ValueError("invalid row")


def scenarios():
    text = (Path(__file__).resolve().parents[1] / "PROJECT_PLAN.md").read_text(encoding="utf-8")
    section = text.split("### 网络实测表", 1)[1].split("\n##", 1)[0]
    return [row.split("|")[1].strip() for row in section.splitlines() if row.startswith("|")][2:]


def summarize(stream):
    reader = csv.DictReader(stream, strict=True)
    require(reader.fieldnames == FIELDS)
    groups = defaultdict(list)
    observed = set()
    allowed = scenarios()
    for row in reader:
        require(None not in row and None not in row.values())
        if not any(row[k] for k in FIELDS[5:]):
            continue
        phone, scene = row["手机平台"], row["场景"]
        require(phone in ("iOS", "Android") and scene in allowed)
        require(row["轮次"].isascii() and row["轮次"].isdigit() and 1 <= int(row["轮次"]) <= 10)
        key = phone, scene, int(row["轮次"])
        require(key not in observed)
        observed.add(key)
        require(row["系统版本"].strip() and row["构建"].strip() and row["拨号"] == "1")
        require(all(row[k] in ("0", "1") for k in FLAGS))
        success = row["动态画面"] == "1"
        require(not success or row["首帧显示"] == "1")
        require(row["失败分类"] in FAILURES or (success and not row["失败分类"]))
        for field in ["首帧毫秒", "恢复毫秒"]:
            value = row[field]
            if value:
                require(value.isascii() and value.isdigit() and int(value) <= 86_400_000)
        groups[phone, scene].append(row)

    def ratio(rows):
        if not rows:
            return "无样本"
        n = sum(r["动态画面"] == "1" for r in rows)
        return f"{n}/{len(rows)} ({n / len(rows):.1%})"

    lines = []
    for (phone, scene), rows in sorted(groups.items()):
        eligible = [r for r in rows if all(r[k] == "1" for k in ["双方在线", "授权有效", "接听"])]
        first = sorted(int(r["首帧毫秒"]) for r in rows if r["动态画面"] == "1" and r["首帧毫秒"])
        issues = Counter(r["失败分类"] for r in rows if r["失败分类"])
        violations = sum(r["首帧显示"] == "1" and any(r[k] != "1" for k in ["授权有效", "认证", "接听"])
                         for r in rows)
        latency = (f"首帧 n={len(first)} 中位 {statistics.median(first):.15g} ms P95 {first[math.ceil(.95*len(first))-1]} ms"
                   if first else "首帧无计时样本")
        counts = " ".join(f"{k} {sum(r[k] == '1' for r in rows)}" for k in FLAGS[2:] if k != "动态画面")
        failure = " ".join(f"{k} {v}" for k, v in sorted(issues.items())) or "无已记录失败"
        lines.append(f"{phone} · {scene} · 动态画面 {ratio(rows)} · 条件成功 {ratio(eligible)} · {counts}"
                     f" · {latency} · {failure} · 越权出画面待排查 {violations}")
    return lines


if __name__ == "__main__":
    try:
        require(len(sys.argv) == 2)
        with Path(sys.argv[1]).open(encoding="utf-8-sig", newline="") as source:
            report = summarize(source)
        print("\n".join(report) or "暂无实测记录")
    except (OSError, ValueError, csv.Error, IndexError):
        raise SystemExit("未生成报告。请核对表头、轮次、完整性、计数及分类要求。") from None

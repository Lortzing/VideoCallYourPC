"""Synthetic rows only. No device access, files, or printing test content."""
import csv
from io import StringIO
from pathlib import Path
import sys

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "rtc"))
from acceptance_report import FIELDS, scenarios, summarize

def check(*entries):
    stream = StringIO()
    writer = csv.DictWriter(stream, FIELDS)
    writer.writeheader()
    writer.writerows(entries)
    stream.seek(0)
    return summarize(stream)


base = dict(zip(FIELDS, ["iOS", scenarios()[0], "", "", "1", "private", "private", "1",
                         "1", "1", "1", "1", "1", "1", "0", "1", "130", "", "", "private"], strict=True))
assert check({}) == []
report = check(base, dict(base, 轮次="2", 首帧毫秒="230"),
               dict(base, 轮次="3", 接听="0", 双方在线="0", 首帧显示="0", 动态画面="0", 失败分类="离线"),
               dict(base, 轮次="4", 动态画面="0", 失败分类="超时"),
               dict(base, 手机平台="Android", 授权有效="0"))
assert len(report) == 2 and not any("private" in r for r in report)
assert "首帧显示 3" in report[1]
assert "100000.5 ms" in check(dict(base, 首帧毫秒="100000"), dict(base, 轮次="2", 首帧毫秒="100001"))[0]
broken = StringIO()
writer = csv.DictWriter(broken, FIELDS)
writer.writeheader()
writer.writerow(base)
writer.writerow(dict(base, 轮次="2"))
try:
    summarize(StringIO(broken.getvalue().replace('private\r\n', '"private\r\n', 1)))
except csv.Error:
    pass
else:
    raise AssertionError("unterminated evidence field")
assert "2/4 (50.0%)" in report[1] and "2/3 (66.7%)" in report[1]
assert "n=2 中位 180 ms P95 230 ms" in report[1] and "超时 1" in report[1]
assert "条件成功 无样本" in report[0] and "越权出画面待排查 1" in report[0]
for rows in [[base, base], [dict(base, 轮次="0")], [dict(base, 失败分类="private")],
             [dict(base, 首帧显示="0")], [dict(base, 动态画面="0")], [dict(base, 首帧毫秒="-1")], [dict(base, 场景="private")]]:
    try:
        check(*rows)
    except ValueError:
        continue
    raise AssertionError("invalid rows accepted")
print("Acceptance summary, denominators, latency, privacy, safety and invalid rows passed")

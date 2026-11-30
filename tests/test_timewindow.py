"""时间窗解析的边界用例：输入规范化不碰存储，必须完全可预测。"""

from __future__ import annotations

import unittest
from datetime import datetime, timedelta

from wxledger import timewindow


class TimeWindowTests(unittest.TestCase):
    def test_named_aliases_resolve_to_local_midnight(self):
        now = datetime.now().astimezone()
        today = now.replace(hour=0, minute=0, second=0, microsecond=0)
        self.assertEqual(timewindow.parse_point("today"), int(today.timestamp()))
        self.assertEqual(timewindow.parse_point("今天"), int(today.timestamp()))
        self.assertEqual(timewindow.parse_point("yesterday"), int((today - timedelta(days=1)).timestamp()))
        self.assertEqual(timewindow.parse_point("tomorrow"), int((today + timedelta(days=1)).timestamp()))

    def test_relative_offsets_are_measured_from_now(self):
        now = int(datetime.now().astimezone().timestamp())
        # 相对偏移对齐到整分钟：同一分钟内的多次调用必须得到同一 epoch，
        # 否则分页第二页算出的窗口漂移，游标会因筛选指纹失配被拒。
        # 代价是最多 59 秒的截断误差，故容差取 60。
        self.assertAlmostEqual(timewindow.parse_point("7d"), now - 7 * 86400, delta=60)
        self.assertAlmostEqual(timewindow.parse_point("24h"), now - 86400, delta=60)
        self.assertAlmostEqual(timewindow.parse_point("30m"), now - 1800, delta=60)

    def test_relative_offsets_are_stable_within_the_same_minute(self):
        self.assertEqual(timewindow.parse_point("7d"), timewindow.parse_point("7d"))
        self.assertEqual(timewindow.parse_point("24h"), timewindow.parse_point("24h"))
        self.assertEqual(timewindow.parse_point("7d") % 60, 0)

    def test_iso_and_epoch_inputs_are_accepted(self):
        self.assertEqual(timewindow.parse_point("1735689600"), 1735689600)
        self.assertEqual(timewindow.parse_point(1735689600), 1735689600)
        local_day = timewindow.parse_point("2026-11-28")
        self.assertEqual(timewindow.iso(local_day)[:10], "2026-11-28")
        spaced = timewindow.parse_point("2026-11-28 10:00")
        explicit = timewindow.parse_point("2026-11-28T10:00:00+08:00")
        self.assertEqual(spaced, explicit)

    def test_empty_bounds_mean_unbounded(self):
        self.assertEqual(timewindow.parse_window(None, None), (None, None))
        self.assertEqual(timewindow.parse_window("", "  "), (None, None))

    def test_invalid_inputs_are_rejected(self):
        for value in ("nonsense", "-5", "0.5", True, object()):
            with self.assertRaises(ValueError):
                timewindow.parse_point(value)
        with self.assertRaises(ValueError):
            timewindow.parse_window("2026-11-28", "2026-11-27")
        with self.assertRaises(ValueError):
            timewindow.parse_window("today", "today")

    def test_conditions_use_half_open_interval(self):
        clauses, params = timewindow.conditions("timestamp", 100, 200)
        self.assertEqual(clauses, ["timestamp >= ?", "timestamp < ?"])
        self.assertEqual(params, [100, 200])
        self.assertEqual(timewindow.conditions("timestamp", None, 200), (["timestamp < ?"], [200]))
        self.assertEqual(timewindow.conditions("timestamp", 100, None), (["timestamp >= ?"], [100]))
        self.assertEqual(timewindow.conditions("timestamp", None, None), ([], []))

    def test_conditions_reject_non_identifier_columns(self):
        with self.assertRaises(ValueError):
            timewindow.conditions("timestamp; DROP TABLE messages", None, None)


if __name__ == "__main__":
    unittest.main()

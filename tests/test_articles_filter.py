"""list_articles 的筛选/瘦身投影/排序/游标一致性。

这组测试锁住"少占上下文"的具体契约：brief 投影必须真的砍字段、match 必须在
SQL 层过滤而不是让调用方二次筛、号名必须回填、desc 分页不能重复或漏行。
"""

from __future__ import annotations

import tempfile
import time
import unittest
from pathlib import Path

from wxledger.config import RuntimeConfig

from helpers import create_plain_fixture, synthetic_service

# 用相对当前时刻的时间戳，`7d` 这类相对窗口才有数据可翻。
NOW = int(time.time())
# 真实公众号链接约 207 字符，夹具必须接近真实长度，否则「瘦身比例」测不出意义。
LONG_URL = "https://mp.weixin.qq.com/s?__biz=" + "MzkwODYyNzk1NQ==&" * 8 + "sn=" + "a" * 40

ARTICLES = [
    ("a1", "车载相机为什么不用 Camera2？", "gh_cam", NOW - 4000, LONG_URL, None),
    ("a2", "Linux 多媒体进阶：DRM 热插拔", "gh_linux", NOW - 3000, LONG_URL, None),
    ("a3", "Flutter 要支持 3D Texture 了", "gh_flutter", NOW - 2000, LONG_URL, None),
    ("a4", "杭州今天限行尾号", "gh_local", NOW - 1000, LONG_URL, None),
    # 发布时间缺失：游标必须能跨过它，且两种方向都不重复。
    ("a5", "无发布时间的一条", "gh_cam", None, None, None),
]


def _account_db(root: Path, account_id: str) -> Path:
    target = root / account_id / "db_storage" / "message" / "message_0.db"
    target.parent.mkdir(parents=True, exist_ok=True)
    return target


class ListArticlesQueryTest(unittest.TestCase):
    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory()
        root = Path(self._tmp.name)
        source = root / "source"
        source.mkdir()
        create_plain_fixture(_account_db(source, "account-a"), articles=ARTICLES)
        store = root / "store"
        self.service = synthetic_service(
            RuntimeConfig(root=source, store_dir=store,
                          export_dir=store / "exports", account_id="account-a")
        )
        self.service.refresh()

    def tearDown(self):
        self._tmp.cleanup()

    def _titles(self, **kwargs):
        return [item["title"] for item in self.service.articles(limit=50, **kwargs)["items"]]

    def test_brief_projection_drops_bulk_fields_but_keeps_identity(self):
        full = self.service.articles(limit=50)["items"]
        brief = self.service.articles(limit=50, brief=True)["items"]
        self.assertEqual(len(full), len(brief))

        # stable_id 必须保留：它是后续 get_article 的唯一钥匙。
        self.assertEqual([item["stable_id"] for item in full],
                         [item["stable_id"] for item in brief])
        for item in brief:
            self.assertNotIn("url", item)
            self.assertNotIn("generation", item)  # 信封已带，逐行重复没有意义
            self.assertIn("title", item)

        # 契约里 `content_untrusted` 是安全标记，瘦身不能把它一起砍掉。
        self.assertTrue(all(item.get("content_untrusted") is True for item in brief))

    def test_brief_is_materially_smaller(self):
        import json

        def size(items):
            return len(json.dumps(items, ensure_ascii=False).encode("utf-8"))

        full = size(self.service.articles(limit=50)["items"])
        brief = size(self.service.articles(limit=50, brief=True)["items"])
        # 真实数据实测约 0.015（200 条 128,536 → 7 条 1,968 字符）。这里只有 5 行、
        # 且标题是短中文，比例不会那么极端，只断言去掉 url/generation 后显著变小。
        self.assertLess(brief, full * 0.7, f"brief 未有效瘦身: {brief} vs {full}")

    def test_account_title_is_backfilled_when_known(self):
        # 合成夹具里联系人名为空表，回填应安静退化成原始 id，而不是报错。
        items = self.service.articles(limit=50, brief=True)["items"]
        self.assertTrue(all("account_title" in item for item in items))
        self.assertTrue(all(item["account_title"] for item in items))

    def test_match_filters_in_sql_with_or_semantics(self):
        hit = self._titles(match="Camera DRM")
        self.assertIn("车载相机为什么不用 Camera2？", hit)
        self.assertIn("Linux 多媒体进阶：DRM 热插拔", hit)
        self.assertNotIn("杭州今天限行尾号", hit)

    def test_match_treats_wildcards_literally(self):
        # `%` 若被当成通配符，就会把全部行都捞出来。
        self.assertEqual(self._titles(match="%"), [])
        self.assertEqual(self._titles(match="_"), [])

    def test_match_rejects_overlong_term(self):
        with self.assertRaises(ValueError):
            self.service.articles(limit=10, match="x" * 41)

    def test_account_include_and_exclude(self):
        # published_at 为 NULL 的行升序排在最前（SQLite 语义），顺序按此断言。
        self.assertEqual(self._titles(account="gh_cam"), ["无发布时间的一条", "车载相机为什么不用 Camera2？"])
        excluded = self._titles(account="!gh_cam")
        self.assertNotIn("无发布时间的一条", excluded)
        self.assertIn("杭州今天限行尾号", excluded)

    def test_order_desc_puts_newest_first(self):
        stamps = [item["published_at"] for item in
                  self.service.articles(limit=50, order="desc", brief=True)["items"]]
        known = [value for value in stamps if value is not None]
        self.assertEqual(known, sorted(known, reverse=True))

    def test_invalid_order_is_rejected(self):
        with self.assertRaises(ValueError):
            self.service.articles(limit=10, order="DESC")

    def test_desc_cursor_pagination_has_no_gaps_or_repeats(self):
        seen: list[str] = []
        cursor = None
        for _ in range(10):
            page = self.service.articles(limit=2, order="desc", brief=True, cursor=cursor)
            seen.extend(item["title"] for item in page["items"])
            cursor = page.get("next_cursor")
            if not cursor:
                break
        self.assertEqual(sorted(seen), sorted(a[1] for a in ARTICLES), "分页出现重复或漏行")

    def test_changing_filters_with_old_cursor_is_refused(self):
        # 命中 3 行、每页 2 行，才一定会产生游标。
        page = self.service.articles(limit=2, order="desc", match="Camera 3D 限行")
        cursor = page.get("next_cursor")
        self.assertTrue(cursor)
        # 换筛选条件复用游标必须被拒，否则会串页。
        with self.assertRaises(Exception):
            self.service.articles(limit=2, order="desc", match="DRM", cursor=cursor)

    def test_relative_window_pagination_is_stable(self):
        # 相对窗口此前每次调用都漂移，导致第 2 页游标失配；对齐到分钟后应可翻页。
        first = self.service.articles(limit=2, since="7d", order="desc", brief=True)
        cursor = first.get("next_cursor")
        self.assertTrue(cursor)
        time.sleep(0.2)
        second = self.service.articles(limit=2, since="7d", order="desc", brief=True, cursor=cursor)
        self.assertTrue(second["items"])


if __name__ == "__main__":
    unittest.main()

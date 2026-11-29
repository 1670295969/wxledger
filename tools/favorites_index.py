"""把 favorite.db 的收藏解析成本地索引（JSONL + Markdown）。

这是 wxledger 之外的辅助脚本：wxledger 本体已内置 ``favorites`` 查询，
这里只做"按主题分组 + 生成可浏览 Markdown"的离线整理。

原则：
- 只读源库，复制到临时目录后以 SQLCipher 认证连接打开，不写回、不改微信。
- 全部路径由命令行传入，脚本不含任何账号、家目录或数据盘假设。
- 不联网、不校验链接可达性（失效检测是另一件事）。

用法::

    wxledger-favorites-index \\
        --db-storage /path/to/WeChat/db_storage \\
        --store /path/to/store \\
        --passphrase-file /path/to/master.pass \\
        --account wxid_xxxxxxxxxxxx \\
        --out /path/to/output
"""
import argparse
import atexit
import collections
import datetime as dt
import hashlib
import html
import json
import re
import shutil
import sys
import tempfile
import xml.etree.ElementTree as ET
from pathlib import Path

def _w(*terms: str) -> str:
    """ASCII 词边界匹配。

    Python 的 ``\\b`` 在中英混排时会失效：`Java虚拟机` 里 ``java\\b`` 不成立，因为
    “虚”属于 \\w。改用显式前置/后置断言，中文字符不参与判定。
    """
    return "|".join(rf"(?<![a-z]){re.escape(term)}(?![a-z])" for term in terms)


# 顺序即优先级；一条可命中多个标签。
TOPICS = [
    ("插件化/Hook/热修复", r"插件化|hook|动态代理|xposed|lsposed|frida|脱壳|反编译|smali|加固|热修复|tinker|virtualapp|双开"),
    ("性能优化", r"性能|卡顿|掉帧|内存泄漏|内存溢出|oom|启动优化|启动速度|leakcanary|systrace|perfetto|ftrace|profiler|jank|渲染|过度绘制|bitmap|包体积|瘦身|crash|崩溃|" + _w("anr")),
    ("音视频/图形", r"音视频|ffmpeg|opengl|vulkan|编解码|h\.?264|h\.?265|mediacodec|surfaceview|textureview|ijkplayer|webrtc|camera|相机|拍照|图形"),
    ("内核/驱动/底层", r"内核|kernel|驱动|driver|uboot|bootloader|文件系统|汇编|嵌入式|交叉编译|缺页|操作系统|io ?模型|io 多路复用|epoll|虚拟内存|页表|进程调度|" + _w("hal", "soc", "arm", "cpu", "linux")),
    ("网络/通信", r"网络|http|socket|okhttp|retrofit|grpc|protobuf|mqtt|websocket|弱网|抓包|路由|" + _w("tcp", "udp", "ssl", "tls", "rpc", "cdn")),
    ("架构/工程/构建", r"架构|设计模式|组件化|模块化|重构|注解|maven|持续集成|代码规范|解耦|" + _w("mvvm", "mvp", "gradle", "apt", "aar", "ci")),
    ("Kotlin/Java/JVM", r"kotlin|协程|coroutine|泛型|反射|rxjava|dart|flutter|hashmap|并发|线程池|threadlocal|synchronized|volatile|class 文件|内部类|集合类|字节码|类加载|虚拟机|内存模型|多线程|锁机制|reentrantlock|optional|rxbus|okio|asm|future 模式|reactor|stringbuilder|javaweb|" + _w("java", "jvm", "gc", "juc", "cas", "aqs")),
    ("Android 框架/UI", r"android|安卓|aosp|activity|fragment|binder|handler|looper|viewpager|scrollview|recyclerview|drawable|适配|动画|自定义控件|jetpack|viewstub|livedata|databinding|coordinatorlayout|viewmodel|navigation|换肤|textview|accessibility|dumpsys|滑动冲突|布局|framework|系统 app|webview|layoutinflater|viewbinding|memoryfile|inflate|绘制顺序|manifest|pageradapter|adapter|" + _w("view", "service", "ams", "pms", "wms", "ui", "apk", "aidl")),
    ("车载/系统定制", r"车机|车载|automotive|carlife|系统定制|rom 定制|framework 定制|launcher 开发|仪表|座舱|" + _w("ivi", "ota", "car service")),
    ("安全/加密", r"安全|加密|解密|签名|证书|混淆|漏洞|注入|权限管理|风控|加固|逆向|验证码"),
    ("数据/存储", r"数据库|greendao|sharedpreference|存储|持久化|序列化|redis|session 共享|" + _w("sqlite", "room", "mmkv", "sp")),
    ("AI/大模型", r"大模型|deepseek|机器学习|深度学习|transformer|chatgpt|prompt|" + _w("llm", "gpt", "agent", "aigc", "ai")),
    ("职业/面试", r"面试|简历|职业|团队|管理|晋升|外包|跳槽|年终|绩效|技术总监|" + _w("offer")),
    ("工具/效率", r"linux 命令|android studio|wireshark|效率工具|快捷键|调试技巧|插件推荐|" + _w("vim", "git", "adb", "shell")),
    ("生活/非技术", r"住房|社保|征信|银行|资金证明|娃|孩子|旅游|装修|贷款|体检|医院|挂号|喘"),
]


def wx_key(url: str):
    """公众号文章身份：__biz + mid + idx。收藏里的链接是 XML 转义过的，比较前必须还原实体。"""
    match = re.search(r"__biz=([^&#|]+)[^#]*?[?&]mid=([^&#|]+)[^#]*?[?&]idx=([^&#|]+)", html.unescape(url))
    return (match.group(1), match.group(2), match.group(3)) if match else None


def clean_url(url: str) -> str:
    """公众号链接只留定位必需参数，去掉场景/分享追踪参数（md 里可读且仍能打开）。"""
    key = wx_key(url)
    if not key:
        return url
    sn = re.search(r"[?&]sn=([0-9a-fA-F]+)", html.unescape(url))
    parts = [f"__biz={key[0]}", f"mid={key[1]}", f"idx={key[2]}"]
    if sn:
        parts.append(f"sn={sn.group(1)}")
    return "https://mp.weixin.qq.com/s?" + "&".join(parts)


def classify(title: str) -> list[str]:
    low = title.lower()
    return [name for name, pattern in TOPICS if re.search(pattern, low)]


def title_of(root):
    for path in ("datalist/dataitem/datatitle", "weburlitem/pagetitle", "pagetitle",
                 "datalist/dataitem/datadesc", "weburlitem/pagedesc", "pagedesc", "desc", "title"):
        value = (root.findtext(path) or "").strip()
        if value:
            return re.sub(r"\s+", " ", value)
    return ""


def build_index(db_storage: Path, store: Path, passphrase_file: Path, account: str, out: Path) -> dict:
    from wxledger import crypto, keys, security

    src_root = db_storage
    aid = account
    sec = security.StoreSecurity(store)
    sec.unlock(passphrase_file.read_bytes())
    tmp = Path(tempfile.mkdtemp(prefix="fav-index-"))
    # 中途抛异常也要清掉临时快照（里面是解密后的明文副本）。
    atexit.register(shutil.rmtree, tmp, ignore_errors=True)
    staged = {}
    for target in ("favorite/favorite.db", "contact/contact.db"):
        src = src_root / target
        for suffix in ("", "-wal", "-shm"):
            candidate = Path(str(src) + suffix)
            if candidate.exists():
                shutil.copy2(candidate, tmp / (src.name + suffix))
        staged[target] = tmp / src.name

    names: dict[str, str] = {}
    by_url: dict[str, str] = {}
    by_key: dict[tuple, str] = {}
    by_title: dict[str, str] = {}
    with sec.activate():
        material = keys.load_material(store, aid, "contact/contact.db", crypto.database_salt(src_root / "contact/contact.db"))
        with crypto.authenticated_connection(staged["contact/contact.db"], material, detected={}) as conn:
            for table in ("contact", "stranger"):
                try:
                    rows = conn.execute(f'SELECT username,remark,nick_name FROM "{table}"').fetchall()
                except Exception:
                    continue
                for username, remark, nick in rows:
                    username = (username or "").strip()
                    if not username:
                        continue
                    label = (remark or "").strip() or (nick or "").strip()
                    if label:
                        names.setdefault(username, label)
        # 公众号名：收藏记录的 fromusr 多为自己（sourcetype=3），真实来源只能靠文章
        # URL/标题回连已建索引里的 articles.account_name。
        current = json.loads((store / "accounts" / hashlib.sha256(aid.encode()).hexdigest()
                              / "current.json").read_text(encoding="utf-8"))
        index_path = (store / "accounts" / hashlib.sha256(aid.encode()).hexdigest()
                      / "generations" / current["generation"] / "index.sqlite.enc")
        from wxledger import security as security_module
        index = security_module.memory_index(index_path)
        try:
            for url_value, account_name, art_title in index.execute(
                    "SELECT url, account_name, title FROM articles WHERE url IS NOT NULL"):
                if not account_name:
                    continue
                by_url.setdefault(html.unescape(url_value.strip()), account_name)
                key = wx_key(url_value)
                if key:
                    by_key.setdefault(key, account_name)
                if art_title:
                    by_title.setdefault(art_title.strip(), account_name)
        finally:
            index.close()
        material = keys.load_material(store, aid, "favorite/favorite.db", crypto.database_salt(src_root / "favorite/favorite.db"))
        with crypto.authenticated_connection(staged["favorite/favorite.db"], material, detected={}) as conn:
            rows = conn.execute(
                "SELECT local_id,type,update_time,content,fromusr FROM fav_db_item ORDER BY update_time"
            ).fetchall()

    records = []
    untitled = 0
    matched = collections.Counter()
    for local_id, ftype, when, content, fromusr in rows:
        try:
            root = ET.fromstring(content)
        except ET.ParseError:
            continue
        title = title_of(root)
        url = html.unescape((root.findtext("link") or root.findtext("weburlitem/stream_weburl") or "").strip())
        if not url:
            match = re.search(r"https?://[^\s<\"]+", content)
            url = html.unescape(match.group(0)) if match else ""
        source = root.find("source")
        source_type = source.get("sourcetype") if source is not None else None
        source_id = (source.get("sourceid") or "").strip() if source is not None else ""
        raw_from = (fromusr or "").strip()
        account = names.get(raw_from, "") if raw_from.startswith("gh_") else ""
        if not account:
            article_account = by_url.get(url) or by_key.get(wx_key(url) or ("", "", "")) or by_title.get(title, "")
            if article_account:
                matched["url" if by_url.get(url) else "bizmididx" if wx_key(url) and by_key.get(wx_key(url)) else "title"] += 1
            account = names.get(article_account) or article_account
        shared_by = names.get(raw_from, "") if raw_from and not raw_from.startswith("gh_") else ""
        saved = dt.datetime.fromtimestamp(when).isoformat(timespec="seconds") if when else ""
        if not title:
            untitled += 1
            title = f"(无标题 type={ftype})"
        topics = classify(title)
        if ftype == 2:
            topics = ["图片收藏"]
        elif ftype == 8:
            topics = ["文件收藏"] + [t for t in topics if t != "生活/非技术"]
        records.append({
            "local_id": local_id,
            "type": ftype,
            "saved_at": saved,
            "year": int(saved[:4]) if saved else 0,
            "title": title,
            "url": url,
            "url_clean": clean_url(url),
            "host": re.sub(r"^https?://([^/]+).*$", r"\1", url) if url else "",
            "source_type": source_type,
            "source_id": source_id,
            "fromusr": (fromusr or "").strip(),
            "source_name": account,
            "shared_by": shared_by,
            "topics": topics,
        })

    out.mkdir(parents=True, exist_ok=True)
    with (out / "favorites.jsonl").open("w", encoding="utf-8") as handle:
        for record in records:
            handle.write(json.dumps(record, ensure_ascii=False) + "\n")

    by_topic = collections.Counter()
    for record in records:
        if not record["topics"]:
            by_topic["未分类"] += 1
        for topic in record["topics"]:
            by_topic[topic] += 1
    by_year = collections.Counter(record["year"] for record in records)
    by_type = collections.Counter(record["type"] for record in records)
    accounts = collections.Counter(record["source_name"] for record in records if record["source_name"])

    summary = {
        "generated_at": dt.datetime.now().isoformat(timespec="seconds"),
        "source": "favorite/favorite.db (read-only, SQLCipher authenticated)",
        "total": len(records),
        "untitled": untitled,
        "by_type": dict(sorted(by_type.items())),
        "by_year": dict(sorted(by_year.items())),
        "by_topic": dict(by_topic.most_common()),
        "top_accounts": dict(accounts.most_common(20)),
        "with_url": sum(1 for r in records if r["url"]),
        "wechat_articles": sum(1 for r in records if r["host"] == "mp.weixin.qq.com"),
        "account_resolution": dict(matched),
    }
    (out / "summary.json").write_text(json.dumps(summary, ensure_ascii=False, indent=2), encoding="utf-8")

    lines = [
        "# 微信收藏索引（十年 Android 资料库）",
        "",
        f"生成时间：{summary['generated_at']}　条目：{len(records)}　含链接：{summary['with_url']}（其中公众号文章 {summary['wechat_articles']}）",
        "",
        "来源：`favorite/favorite.db`，只读认证打开，未修改微信数据；本地主题标签由标题关键词推断，非微信原生标签（原生 `fav_tag_db_item` 为空）。",
        "",
        "## 主题分布",
        "",
        "| 主题 | 条数 |",
        "| --- | --- |",
    ]
    for topic, count in by_topic.most_common():
        lines.append(f"| {topic} | {count} |")
    lines += ["", "## 按主题浏览", ""]
    order = [name for name, _ in TOPICS] + ["图片收藏", "文件收藏", "未分类"]
    for topic in order:
        group = [r for r in records if (r["topics"] or ["未分类"]) and (topic in r["topics"] or (topic == "未分类" and not r["topics"]))]
        if not group:
            continue
        group.sort(key=lambda r: r["saved_at"], reverse=True)
        lines.append(f"### {topic}（{len(group)}）")
        lines.append("")
        for record in group:
            name = f" — {record['source_name']}" if record["source_name"] else ""
            link = f" [原文]({record['url_clean']})" if record["url_clean"] else ""
            lines.append(f"- `{record['saved_at'][:10]}` {record['title']}{name}{link}")
        lines.append("")
    (out / "INDEX.md").write_text("\n".join(lines), encoding="utf-8")
    return summary


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="把微信收藏解析成 JSONL + Markdown 主题索引（只读）")
    parser.add_argument("--db-storage", required=True, help="微信 db_storage 目录")
    parser.add_argument("--store", required=True, help="wxledger store 目录")
    parser.add_argument("--passphrase-file", required=True, help="store 主密码文件")
    parser.add_argument("--account", required=True, help="微信账号 id（如 wxid_xxx）")
    parser.add_argument("--out", required=True, help="输出目录")
    args = parser.parse_args(argv)

    db_storage = Path(args.db_storage).expanduser()
    store = Path(args.store).expanduser()
    passphrase_file = Path(args.passphrase_file).expanduser()
    out = Path(args.out).expanduser()

    for label, path, kind in (("db-storage", db_storage, "dir"),
                              ("store", store, "dir"),
                              ("passphrase-file", passphrase_file, "file")):
        if not (path.is_dir() if kind == "dir" else path.is_file()):
            print(json.dumps({"error": f"{label}_not_found", "path": str(path)}, ensure_ascii=False))
            return 2

    summary = build_index(db_storage, store, passphrase_file, args.account, out)
    print(json.dumps({k: summary[k] for k in ("total", "untitled", "with_url", "wechat_articles", "by_topic", "by_year")},
                     ensure_ascii=False, indent=1))
    print("out:", out)
    return 0


if __name__ == "__main__":
    sys.exit(main())

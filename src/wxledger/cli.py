"""Command-line adapter. Business operations live in :mod:`wxledger.service`."""

from __future__ import annotations

import argparse
import getpass
import json
import logging
import sqlite3
import sys
from pathlib import Path
from typing import Any

from . import profiles as profile_registry
from .config import load_config
from .sync import watch
from .errors import WxLocalError
from .service import WxLocalService


def _scope(parser: argparse.ArgumentParser, include_source_mode: bool = False) -> None:
    parser.add_argument("--config", default=argparse.SUPPRESS, help="显式 JSON 配置文件，不会自动发现")
    parser.add_argument("--root", help="显式授权的数据根目录")
    parser.add_argument("--store", help="wxledger 私有状态目录")
    parser.add_argument("--account", help="指定目录账号标识")
    parser.add_argument("--passphrase-fd", type=int, help="显式继承的主密码输入fd；不读取env/config/argv明文密码")
    if include_source_mode:
        parser.add_argument("--source-mode", choices=("offline", "staged", "live"), default=None)
        parser.add_argument("--sync-strategy", choices=("incremental", "full"), default=None,
                            help="增量同步（默认）或强制全量重建")


def _service(args: argparse.Namespace) -> WxLocalService:
    names = {"root": "root", "store": "store_dir", "export_dir": "export_dir", "account": "account_id",
             "source_mode": "source_mode", "sync_strategy": "sync_strategy", "max_records": "max_export_records"}
    for name in ("poll_seconds", "debounce_seconds", "min_interval_seconds", "content_check_seconds",
                 "retry_count", "backoff_seconds", "max_backoff_seconds", "initial_refresh", "max_cycles"):
        names[name] = "watch_" + name
    config = load_config(Path(args.config) if getattr(args, "config", None) else None,
                         **{target: getattr(args, source, None) for source, target in names.items()})
    return WxLocalService(config)


def _parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(prog="wxledger")
    parser.add_argument("--config", help="显式 JSON 配置文件")
    subparsers = parser.add_subparsers(dest="command", required=True)

    store = subparsers.add_parser("store")
    store_commands = store.add_subparsers(dest="store_command", required=True)
    store_init = store_commands.add_parser("init", help="在全新目录显式初始化加密存储")
    _scope(store_init)

    for name in ("status", "doctor"):
        command = subparsers.add_parser(name)
        _scope(command)

    accounts = subparsers.add_parser("accounts")
    _scope(accounts, True)

    keys = subparsers.add_parser("keys")
    key_commands = keys.add_subparsers(dest="keys_command", required=True)
    key_import = key_commands.add_parser("import")
    _scope(key_import, True)
    key_import.add_argument("--database", required=True, help="db_storage 内数据库相对路径")
    key_import.add_argument("--kind", choices=("passphrase", "raw_key"), required=True)
    key_import.add_argument("--file", help="私有密钥输入文件，不会读取命令行中的密钥值")
    key_import.add_argument(
        "--profile",
        choices=(profile_registry.AUTO_PROFILE, *profile_registry.PROFILE_IDS),
        default=profile_registry.AUTO_PROFILE,
        help="SQLCipher 参数组合；默认 auto 由页级 HMAC 认证判定（4.x/3.x 均可）",
    )
    key_inspect = key_commands.add_parser("inspect")
    _scope(key_inspect)
    key_capture = key_commands.add_parser("capture", help="从运行中的微信进程内存捕获 raw key（仅 Linux，需 ptrace 权限）")
    _scope(key_capture, True)
    key_capture.add_argument("--pid", type=int, action="append", default=None, help="只扫描指定微信 pid，可重复")
    key_capture.add_argument("--max-scan-bytes", type=int, default=None)
    key_capture.add_argument("--max-region-bytes", type=int, default=None)
    key_capture.add_argument("--max-candidates", type=int, default=None)
    key_capture.add_argument("--max-verifications", type=int, default=None,
                             help="候选密钥×目标库的页认证次数上限（3.x 多库共用同一把 key）")

    schema = subparsers.add_parser("schema")
    schema_commands = schema.add_subparsers(dest="schema_command", required=True)
    schema_inspect = schema_commands.add_parser("inspect")
    _scope(schema_inspect, True)

    refresh = subparsers.add_parser("refresh", aliases=["import-snapshot"])
    _scope(refresh, True)
    refresh.add_argument("--snapshot", action="store_true", default=False,
                         help="先冻结活动源的一致性副本再刷新；微信保持运行也可更新")

    watcher = subparsers.add_parser("watch", help="监控授权源；配合 --snapshot 可在源持续写入时安全刷新")
    _scope(watcher, True)
    watcher.add_argument("--snapshot", action="store_true", default=False,
                         help="每轮刷新前先冻结活动源的一致性副本")
    watcher.add_argument("--once", action="store_true")
    for name in ("poll-seconds", "debounce-seconds", "min-interval-seconds", "content-check-seconds",
                 "backoff-seconds", "max-backoff-seconds"):
        watcher.add_argument("--" + name, type=float)
    watcher.add_argument("--retry-count", type=int)
    watcher.add_argument("--max-cycles", type=int)
    watcher.add_argument("--initial-refresh", action=argparse.BooleanOptionalAction, default=None)

    for name in ("contacts", "sessions", "messages", "articles"): 
        command = subparsers.add_parser(name)
        _scope(command)
        command.add_argument("--limit", type=int, default=None)
        command.add_argument("--cursor")
        if name == "messages":
            command.add_argument("--conversation")
            command.add_argument("--order", choices=("asc", "desc"), default="asc",
                                 help="asc=从最早往后翻；desc=从最新往前翻")
        if name in ("messages", "articles"):
            command.add_argument("--since", help="时间下界（含）：today/yesterday/7d/24h/epoch/ISO")
            command.add_argument("--until", help="时间上界（不含）：today/yesterday/7d/epoch/ISO")

    search = subparsers.add_parser("search")
    _scope(search)
    search.add_argument("query")
    search.add_argument("--limit", type=int, default=None)
    search.add_argument("--cursor")
    search.add_argument("--order", choices=("asc", "desc"), default="asc",
                        help="asc=从最早往后翻；desc=从最新往前翻")
    search.add_argument("--since", help="时间下界（含）：today/yesterday/7d/24h/epoch/ISO")
    search.add_argument("--until", help="时间上界（不含）：today/yesterday/7d/epoch/ISO")

    favorites = subparsers.add_parser("favorites", help="列出微信收藏（只读，不改写收藏或标签）")
    _scope(favorites)
    favorites.add_argument("--limit", type=int, default=None)
    favorites.add_argument("--cursor")
    favorites.add_argument("--kind", type=int, default=None,
                           help="微信 favitem 类型：5=文章/链接 2=图片 8=文件 1=文本")
    favorites.add_argument("--order", choices=("asc", "desc"), default="desc",
                           help="desc=最近收藏在前（默认）；asc=从最早往后翻")
    favorites.add_argument("--since", help="收藏时间下界（含）：today/yesterday/7d/epoch/ISO")
    favorites.add_argument("--until", help="收藏时间上界（不含）：today/yesterday/7d/epoch/ISO")

    favorites_search = subparsers.add_parser("search-favorites", help="在收藏的标题/摘要/链接里搜")
    _scope(favorites_search)
    favorites_search.add_argument("query")
    favorites_search.add_argument("--limit", type=int, default=None)
    favorites_search.add_argument("--cursor")
    favorites_search.add_argument("--order", choices=("asc", "desc"), default="desc")
    favorites_search.add_argument("--since", help="收藏时间下界（含）：today/yesterday/7d/epoch/ISO")
    favorites_search.add_argument("--until", help="收藏时间上界（不含）：today/yesterday/7d/epoch/ISO")

    stats = subparsers.add_parser("stats")
    _scope(stats)
    stats.add_argument("--since", help="时间下界（含）：today/yesterday/7d/24h/epoch/ISO")
    stats.add_argument("--until", help="时间上界（不含）：today/yesterday/7d/epoch/ISO")

    article = subparsers.add_parser("article")
    _scope(article)
    article.add_argument("stable_id")

    export = subparsers.add_parser("export")
    _scope(export)
    export.add_argument("--export-dir")
    export.add_argument("--kind", choices=("all", "messages", "contacts", "sessions", "articles", "favorites"), default="all")
    export.add_argument("--format", choices=("jsonl", "markdown"), default="jsonl")
    export.add_argument("--max-records", type=int, default=None)
    export.add_argument("--allow-plaintext-export", action="store_true", default=None,
                        help="明确同意将敏感记录导出为明文；默认拒绝")
    return parser


def _master_prompt(confirm=False):
    from .errors import ConfigurationError
    import warnings
    try:
        with warnings.catch_warnings():
            warnings.simplefilter("error", getpass.GetPassWarning)
            secret = getpass.getpass("存储主密码（不回显）: ")
            if confirm and secret != getpass.getpass("再次输入存储主密码: "):
                raise ConfigurationError("两次主密码不匹配")
            return secret
    except (getpass.GetPassWarning, EOFError):
        raise ConfigurationError("无法安全隐藏输入；请显式传入继承的passphrase-fd") from None


def _run(args: argparse.Namespace) -> Any:
    service = _service(args)
    from .security import read_passphrase_fd
    descriptor = getattr(args, "passphrase_fd", None)
    if args.command == "store":
        secret = read_passphrase_fd(descriptor) if descriptor is not None else _master_prompt(confirm=True)
        return service.initialize_store(secret)
    if descriptor is not None:
        service.unlock(read_passphrase_fd(descriptor))
    elif args.command not in {"status", "doctor"}:
        service.unlock(_master_prompt())
    args.account = service.config.account_id
    if hasattr(args, "source_mode"):
        args.source_mode = service.config.source_mode
    if args.command == "watch":
        return watch(service, once=args.once, snapshot=args.snapshot,
                     emit=lambda event: print(json.dumps(event, ensure_ascii=False, sort_keys=True), flush=True))
    if args.command == "status":
        return service.status()
    if args.command == "doctor":
        return service.doctor()
    if args.command == "accounts":
        return service.list_accounts(args.source_mode)
    if args.command == "keys":
        if args.keys_command == "inspect":
            return service.inspect_keys(args.account)
        if args.keys_command == "capture":
            return service.capture_keys(
                args.account,
                pids=args.pid,
                max_scan_bytes=args.max_scan_bytes,
                max_region_bytes=args.max_region_bytes,
                max_candidates=args.max_candidates,
                max_verifications=args.max_verifications,
            )
        if args.file:
            return service.import_key_file(
                args.account,
                args.database,
                args.kind,
                Path(args.file).expanduser(),
                profile=args.profile,
            )
        from .errors import ConfigurationError
        import warnings
        try:
            with warnings.catch_warnings():
                warnings.simplefilter("error", getpass.GetPassWarning)
                secret = getpass.getpass(f"{args.kind}（不会显示在屏幕上）: ")
        except (getpass.GetPassWarning, EOFError):
            raise ConfigurationError("无法安全隐藏输入；请显式使用私有密钥文件") from None
        return service.import_key_prompt(args.account, args.database, args.kind, secret, profile=args.profile)
    if args.command == "schema":
        return service.inspect_schema(args.account, args.source_mode)
    if args.command in {"refresh", "import-snapshot"}:
        return service.refresh(args.account, args.source_mode, snapshot=args.snapshot)
    if args.command == "contacts":
        return service.contacts(args.account, args.limit, args.cursor)
    if args.command == "sessions":
        return service.sessions(args.account, args.limit, args.cursor)
    if args.command == "messages":
        return service.messages(args.account, args.limit, args.cursor, args.conversation, args.order,
                                args.since, args.until)
    if args.command == "search":
        return service.search(args.query, args.account, args.limit, args.cursor, args.order,
                              args.since, args.until)
    if args.command == "stats":
        return service.stats(args.account, args.since, args.until)
    if args.command == "articles":
        return service.articles(args.account, args.limit, args.cursor, args.since, args.until)
    if args.command == "favorites":
        return service.favorites(args.account, args.limit, args.cursor, args.kind, args.order,
                                 args.since, args.until)
    if args.command == "search-favorites":
        return service.search_favorites(args.query, args.account, args.limit, args.cursor, args.order,
                                        args.since, args.until)
    if args.command == "article":
        return service.article(args.stable_id, args.account)
    if args.command == "export":
        return service.export(args.kind, args.format, args.account, args.max_records,
                              allow_plaintext_export=args.allow_plaintext_export is True)
    raise AssertionError(f"unhandled command {args.command}")


def main(argv: list[str] | None = None) -> int:
    logging.basicConfig(stream=sys.stderr, level=logging.WARNING)
    parser = _parser()
    args = parser.parse_args(argv)
    try:
        result = _run(args)
        print(json.dumps(result, ensure_ascii=False, sort_keys=True, default=str))
        return 0
    except KeyboardInterrupt:
        print(json.dumps({"event": "stopped", "cancelled": True}), flush=True)
        return 130
    except WxLocalError as exc:
        print(json.dumps({"error": exc.code, "message": str(exc) or exc.code}, ensure_ascii=False), file=sys.stderr)
        return exc.exit_code
    except sqlite3.Error as exc:
        print(json.dumps({"error": "storage_error", "message": f"{type(exc).__name__}: {exc}"},
                         ensure_ascii=False), file=sys.stderr)
        return 14
    except (ValueError, OSError):
        print(json.dumps({"error": "invalid_request", "message": "invalid_request"}, ensure_ascii=False), file=sys.stderr)
        return 2


if __name__ == "__main__":
    raise SystemExit(main())

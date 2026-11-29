"""User-visible failures with stable machine-readable categories."""

from __future__ import annotations


class WxLocalError(Exception):
    exit_code = 1
    code = "wxlocal_error"


class ConfigurationError(WxLocalError):
    exit_code = 2
    code = "configuration_error"


class NotFoundError(WxLocalError):
    exit_code = 3
    code = "not_found"


class PermissionProblem(WxLocalError):
    exit_code = 4
    code = "permission_denied"


class PathBoundaryError(WxLocalError):
    exit_code = 5
    code = "path_boundary_error"


class SnapshotError(WxLocalError):
    exit_code = 6
    code = "snapshot_error"


class DecryptError(WxLocalError):
    exit_code = 7
    code = "decrypt_error"


class KeyStoreError(WxLocalError):
    exit_code = 8
    code = "key_store_error"


class SchemaError(WxLocalError):
    exit_code = 9
    code = "schema_error"


class CursorError(WxLocalError):
    exit_code = 10
    code = "cursor_error"


class BudgetError(WxLocalError):
    exit_code = 11
    code = "budget_error"


class UnsupportedCapability(WxLocalError):
    exit_code = 12
    code = "unsupported_capability"


class StructureUnverifiable(WxLocalError):
    """页认证已通过，但结构检查因源库依赖本机缺失的虚拟表模块而无法执行。

    微信 4.x 的 ``*_fts.db`` 使用 WCDB 自定义 FTS 模块，本机 SQLCipher 未注册该模块，
    ``PRAGMA integrity_check`` 会直接返回 "SQL logic error"。这类库不能当作"已校验"，
    也绝不读取其内容，只如实标记为结构不可校验。
    """
    exit_code = 13
    code = "structure_unverifiable"


class StorageError(WxLocalError):
    """底层 SQLite 存储错误（磁盘、内存、容量、损坏）原样上抛，不做静默降级。"""
    exit_code = 14
    code = "storage_error"

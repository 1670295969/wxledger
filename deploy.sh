#!/usr/bin/env bash
# 把 git 仓库的 wxledger 包部署成运行时的 wxlocal 包。
#
# 为什么需要改名：项目对外叫 WxLedger、包名 `wxledger`，但早先的原型已经以
# `wxlocal` 装进了 venv（.pth 指向 /home/liu/.local/opt/wxlocal/src），
# 持久化标识也沿用 wxlocal 前缀。运行时就按 wxlocal 加载，所以这里做一次
# 包名替换，避免仓库与运行副本长期漂移。
#
# 用法：
#   ./deploy.sh           部署并校验
#   ./deploy.sh --check   只比对差异，不写入
set -euo pipefail

REPO_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
SRC="$REPO_DIR/src/wxledger"
DEST="/home/liu/.local/opt/wxlocal/src/wxlocal"
PYTHON="/home/liu/.local/opt/wxlocal/venv/bin/python"

[[ -d $SRC ]] || { echo "找不到源码目录: $SRC" >&2; exit 1; }
[[ -d $DEST ]] || { echo "找不到运行目录: $DEST" >&2; exit 1; }

mode="${1:-apply}"
changed=0

for file in "$SRC"/*.py; do
    name="$(basename "$file")"
    target="$DEST/$name"
    # 仅替换包名标识符；格式 id 早已是 wxlocal.*，不受影响。
    sed 's/wxledger/wxlocal/g' "$file" > "$target.tmp"
    if [[ -f $target ]] && cmp -s "$target.tmp" "$target"; then
        rm -f "$target.tmp"
    else
        changed=$((changed + 1))
        if [[ $mode == "--check" ]]; then
            echo "有差异: $name"
            rm -f "$target.tmp"
        else
            mv "$target.tmp" "$target"
            chmod 644 "$target"
            echo "已更新: $name"
        fi
    fi
done

if [[ $mode == "--check" ]]; then
    [[ $changed -eq 0 ]] && echo "运行副本与仓库一致" || echo "共 $changed 个文件存在差异"
    exit 0
fi

# 部署后必须能编译，否则 MCP 启动会直接失败。
"$PYTHON" -m py_compile "$DEST"/*.py || { echo "编译失败，已中止" >&2; exit 1; }

# 校验关键能力真的在：新参数若丢失说明部署没生效。
CHANGED_COUNT=$changed "$PYTHON" - "$DEST" <<'PY'
import importlib, inspect, os, sys
from pathlib import Path
sys.path.insert(0, str(Path("/home/liu/.local/opt/wxlocal/src")))
query = importlib.import_module("wxlocal.query")
params = inspect.signature(query.list_articles).parameters
missing = {"account", "match", "order", "brief"} - set(params)
if missing:
    raise SystemExit(f"部署校验失败，缺少参数: {sorted(missing)}")
print(f"部署完成：{os.environ['CHANGED_COUNT']} 个文件更新，list_articles 参数 = {list(params)}")
PY

echo
echo "需要重启 MCP 才能生效：连接器管理页里断开并重新连接 wxlocal。"

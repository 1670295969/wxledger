# WxLedger 0.6.2

本人授权下的微信本地数据读取与导出工具，共用 Python service、JSON CLI 和 MCP stdio。**只读**：源库连接一律 `mode=ro` + `PRAGMA query_only=ON`，不发消息、不写回源库。仅处理本人或明确授权的数据；自动密钥捕获只在 Linux 下由显式命令触发，只读**可确认为微信**的运行中进程内存（不 attach、不写、不暂停），其他平台与任意 pid 一律拒绝；不读取或修改 Agent 配置、不联网获取文章。

## 实测状态

| 项目 | 状态 |
| --- | --- |
| Linux + 微信 4.x 真实账户 | 已跑通全链路（消息 / 联系人 / 会话 / 公众号文章 / 收藏） |
| 真实 27 个库的解析情况 | 6 个解析入库；9 个 `needs_key`（密钥懒加载，未进内存）；3 个 `*_fts.db` 结构无法校验；9 个未知 schema。未解析的库只计数不猜 |
| 3.x | 仅按公开文档构造的合成库，**未在真实 3.x 账号上做过真实解密** |
| Windows / macOS | 捕获与私有状态后端**未实现** |
| 活动源不停写刷新（`--snapshot`） | **真实微信 4.1 客户端运行且 WAL 持续写入下已验证**：5s 采样有 2 个 WAL 的 mtime 前进；`refresh --snapshot` exit 0 发布新代 `20261130T111320Z-c4e15ab79001`，冻结 54 文件 / 670MiB / 6.14s / attempts 1，增量复用 17 库、重解析 4 库、+54 插入 / +22 更新，新代记录 237,338 消息 / 79,278 文章；同一写入条件下历史两次直读 `refresh` 均 exit 6「源整体在刷新期间发生变化」。写入是间歇的（另一次 8s 采样完全静默），所以直读不是必然失败、只是不可靠；`--snapshot` 只需冻结期间两遍扫描的几秒静默窗口 |
| 跨平台、其他微信版本 | 未验收 |

长正文：`compress_content`（4.x）与 `CompressContent`（3.x）按 BLOB=zstd / TEXT=UTF-8 解码后入库；两份正文都非空且不同时保留主字段、只计数上报。未实现的读取能力：媒体/文件正文、`BytesExtra` 解析、`live` 源（一律拒绝）。

## 安全存储

0.4.0 强制加密敏感本地状态，没有明文索引开关或测试绕过。主密码经随机16字节salt和固定scrypt参数（N=32768、r=8、p=1、32字节输出）派生会话密钥，使用 `cryptography` 的 AES-256-GCM。每个对象独立随机12字节nonce，AAD绑定格式和相对对象路径；损坏、替换或错密码失败关闭，不自动重建。

- `security.json` 只公开格式、KDF参数、随机salt和认证key-check，不含账号、聊天或源密钥。
- `index.sqlite.enc` 是内存SQLite serialize后的AEAD密文；增量合并、排序临时数据、查询均在内存，不创建明文SQLite临时文件。
- `messages-NNN.sqlite.enc` 是**体积受控的消息正文分片**（v3 布局：按 `conversation_id, timestamp, stable_id` 有序一次扫描顺序灌片，单片目标 `message_shard_bytes`，默认 8MiB；`message_shards` 只作开关，0/1 关闭）。每片在 manifest 里记 `[lo, hi]` 会话边界，所以按会话查询只解覆盖该 id 的 1 片（超大会话自然跨连续几片），跨会话列表与全文检索逐片解密后归并，累积结果每轮裁剪回 `limit+1` 行。于是单次查询峰值 ≈ 2×单片体积 + 常数，与全库体积解耦：1.03GB 正文切成 102 片、最大片 15MB。派生投影，每次刷新重建、不参与增量判定；任一分片缺失即回退全量索引，分片存在但认证失败则报错；开关与目标体积属布局身份，改配置触发全量重建。
- `meta.sqlite.enc` 是从 `index.sqlite.enc` 派生的**元数据投影 v2**（联系人/会话/收藏 + 消息的`timestamp/conversation_id/sender_id` 计数窄表，**不含消息正文、也不含稳定 ID 与索引**）。v2 把文章表移出、去掉只服务 `count(*)` 的两个索引，实测 178MB → 22MB。旧代没有该文件时查询回退全量索引，文件存在但认证失败则直接报错（不静默降级）。
- `articles-NNN.sqlite.enc` 是**文章分片**（按 `stable_id` 哈希，`article_shards` 默认 16）：公众号列表跨片归并，取单篇正文只解 1 片；统计按片聚合（计数求和、公众号去重取并集）。
- 真实 Linux 4.x 账户实测（1.24GB 全量 / 236,832 消息 / 79,016 文章 / 767 会话，峰值 RSS）：
  消息列表 371MB → **91MB**（4.7s → 2.8s）；全文检索 373MB → **73MB**（5.8s → 4.2s）；公众号列表 385MB → **67MB**（1.2s → 0.5s）；统计 385MB → **80MB**（0.6s）；联系人/会话/收藏 ~385MB → **80MB**（0.3s）；单会话 37MB → **70MB**（会话被体积切片后单片下限变大，换来跨会话与检索不再受尾部尖峰支配）。解密改为按块流式 + 按密文长度预分配缓冲，查询路径跳过整文件 SHA-256，AEAD 语义不变。
- 完整 `manifest.json.enc` 包括敏感来源、覆盖与增量身份信息，整体AEAD加密。
- `current.json` 仅含格式、账号SHA-256标识、随机generation；账号目录与密钥目录均以hash命名，密钥记录内材料也经AEAD保护。
- 主密码只从隐藏终端输入或显式继承fd读取；不接受命令行密码值、环境变量或配置明文密码；不自动持久化主密钥。Python服务可显式传passphrase，供授权应用和合成测试。
- 首次初始化必须显式执行 `store init`，只允许新空目录；旧0.3明文状态明确拒绝，不自动迁移、删除或覆盖。请自行安全保管旧状态并使用全新store重新导入。
- Unix私有目录0700、文件0600；Windows在经验证的DACL后端可用前拒绝私有状态。macOS原生行为未验收。

威胁边界：加密保护离线磁盘对象，不防御已控制同一用户会话/进程的攻击者，不隐藏密文长度、generation数量/时间或公开配置。不提供硬件密钥、系统钥匙串、密钥轮换、内存可靠擦除或防历史回滚保证。解锁后Python/SQLite内存含敏感数据，操作系统swap、core dump、休眠及备份应由主机安全策略保护。不能把本版本视为经过第三方审计的凭据管理器。

## 安装

需要支持SQLite serialize/deserialize的Python构建（通常Python 3.11+）；缺少能力时不能处理缓存。直接依赖 `mcp==2.3.0`、`sqlcipher3-binary==0.6.0`、`cryptography==50.0.2`。原生依赖在所有操作系统/CPU的可安装性未经逐一验证。

```sh
python -m pip install .
wxledger --help
wxledger doctor
```

zstd正文可选安装 `python -m pip install '.[compression]'`。依赖缺失、SQLCipher4不支持或页认证失败均不降级、不返回伪空内容。

## CLI

以下变量均为用户显式指定的授权路径。store必须与源目录分离，并使用全新专用目录。

```sh
ROOT="<授权数据根>"
STORE="<全新私有状态目录>"
wxledger store init --store "$STORE"
wxledger accounts --root "$ROOT" --store "$STORE"
ACCOUNT="<选定的account_id>"
wxledger keys import --root "$ROOT" --store "$STORE" --account "$ACCOUNT" --database "<相对数据库路径>" --kind passphrase
wxledger schema inspect --root "$ROOT" --store "$STORE" --account "$ACCOUNT" --source-mode offline
wxledger refresh --root "$ROOT" --store "$STORE" --account "$ACCOUNT" --source-mode offline
wxledger messages --root "$ROOT" --store "$STORE" --account "$ACCOUNT" --limit 50
wxledger favorites --root "$ROOT" --store "$STORE" --account "$ACCOUNT" --limit 20   # 收藏，默认最近在前
wxledger search-favorites "插件化" --root "$ROOT" --store "$STORE" --account "$ACCOUNT"
wxledger stats --since 7d --root "$ROOT" --store "$STORE" --account "$ACCOUNT"
wxledger status --store "$STORE"
```

初始化隐藏输入主密码两次；每次敏感命令隐藏输入主密码。源SQLCipher密钥是另一份用户提供的材料：`keys import` 无`--file`时隐藏输入；`--kind raw_key --file <0600文件>` 接受32字节raw key的64字符hex文件；passphrase文件按UTF-8读入，仅去掉一个末尾换行。源密钥按账号、相对数据库路径和SQLCipher salt严格绑定，导入后加密存储。`status`/`doctor`锁定时只显示非敏感公开状态。

自动化使用 `--passphrase-fd <大于等于3的继承fd>`，不得将密码字符串写进argv或环境变量。fd需由可信调用方显式建立并继承；程序不主动寻找密码文件、不读取stdin作为密码，读取长度有上限。

Python服务示例（密码必须由调用方安全取得，不应硬编码）

```python
service = WxLocalService(config)
service.initialize_store(passphrase)  # 仅新空目录首次显式调用
service.lock()
service.unlock(passphrase)            # 或 WxLocalService(config, passphrase=passphrase)
result = service.messages()
service.lock()
```

锁定时账号枚举、读、刷新、schema检查与密钥导入均拒绝，只有status/doctor保留无身份的公开状态。不同service不共享按路径缓存的隐式主密钥；底层敏感存储API也需要显式安全上下文。service敏感读取通过contextvars绑定账号和规范化db_storage路径，并验证加密manifest的来源；同账号切换root后必须先刷新，旧cursor也不能越过来源范围。

### 收藏（favorite.db，0.5.0 起）

`favorites` / `search-favorites` 读取 `favorite.db` 的 `fav_db_item`，把标题、摘要、链接、来源类型和原始 favitem XML 写入加密索引，随 `refresh` 一起更新。

- **只读**：不写回微信，不创建或修改收藏标签（`fav_tag_db_item` / `fav_bind_tag_db_item` 只登记、不解析）；
- **不编造**：标题取 `datalist/dataitem/datatitle`（真实账户中绝大多数有值），取不到就留空并在 notes 记 `favorite_rows_without_title`；公众号名只在 `fromusr` 是 `gh_` 时保留——微信把公众号文章的来源记成"自己"（实测绝大多数条目如此），本地没有 `__biz` → 昵称的可靠映射，所以多数收藏没有号名；
- **不联网**：链接只存字符串并还原 XML 实体（`&amp;`），从不访问；
- **不猜结构**：`fav_db_item` 缺审计字段或标签表形状变化一律 `unsupported`；单条 XML 畸形只跳过并计数，DTD/实体一律拒绝；
- 索引格式升到 v3（新增 `favorites` 表），旧 generation 不兼容，升级后首次 `refresh` 是全量。

### 自动密钥捕获（仅 Linux，0.4.1 起）

`wxledger keys capture` 在显式调用下从运行中的微信进程内存提取各库 SQLCipher raw key，免去手工定位密钥。前提：微信已登录并运行，且本进程具备 ptrace 权限（root 或 CAP_SYS_PTRACE；`ptrace_scope=1` 下非父进程必须用 root）。

- 只读 `/proc/<pid>/maps` 与 `/proc/<pid>/mem`：不 attach、不写、不暂停、不改动微信；
- 只接受 comm 或 exe 可确认为微信（wechat/weixin）的进程，其他 pid 返回 permission_denied；
- 候选为内存中的 `x'<64位hex>'` 或 `x'<64位hex密钥+32位hex盐>'`；逐个用页1 HMAC 认证，认证失败即丢弃，绝不以"可能对"的密钥绑定；
- 捕获结果只经 AEAD 加密写入密钥 vault；输出仅含绑定路径、salt 和密钥 SHA-256 指纹前16位，从不回显密钥本身；
- 有界：默认最多扫描1GiB、单区域512MiB、候选4096个；达到上限即停止并标记 `truncated`，不静默继续；
- Windows/macOS 未实现；`live` 源仍拒绝，捕获只解决密钥来源，不改变一致性前提。

## 微信 3.x 支持（0.4.2 起）

同一套 CLI/MCP 现在同时认两种目录布局与两代 SQLCipher 参数：

| 代 | 目录布局 | SQLCipher 参数（profile） |
|---|---|---|
| 4.x | `<root>/<account>/db_storage/*.db` | 4096 页、PBKDF2-HMAC-SHA512(256000)、HMAC-SHA512 |
| 3.x | `<root>/<account>/Msg/*.db`（含旧版 `Msg/Multi/` 分片） | 4096 或 1024 页、PBKDF2-HMAC-SHA1(64000)、HMAC-SHA1 |

参数组合由 `wxledger/profiles.py` 固定登记，配置文件与命令行只能选登记过的标识，不能注入任意 pragma 值。

**密钥与参数都不靠猜**：`keys import --profile auto`（默认）会把登记的 profile 逐个尝试，只有页级 HMAC 认证 + 结构检查都通过的组合才被采用；认证失败一律 fail-closed，不做"最像的一个"降级。认证成功的具体 profile 会写进该库的 coverage（`crypto_profile`）与 manifest（`detected_crypto_profiles`）。也可以用 `--profile <id>` 显式固定，此时不会回退到其他参数。

3.x 结构只读 `MSG` / `Contact` / `Session` / `Name2ID` 四张表（字段来自公开文档），其它表（FTS、媒体索引等）不读也不猜，只在 reason 里报告被忽略的表数量。`StrContent` 只按 UTF-8 接受，不存在的正文不伪造：

- `IsSender=1` 记为本机账号；群聊收到时若正文带 `wxid:\n` 前缀则取该 wxid，否则用会话 ID，不猜；
- `Type=49` 只有 appmsg 结构才产出文章，文件/引用/转账等非 appmsg 行会跳过并在 `notes` 计数；
- 非空 `CompressContent`（压缩正文）不解压，跳过并在 `notes` 里给出 `compressed_rows_skipped=N`；
- 没有 `Session` 表时，用消息的最大 `CreateTime` 推导会话，`unread_count` 记为 null 而不是 0。

3.x 的同一把 raw key 通常覆盖多个库，`keys capture` 会用同一候选逐个认证并分别绑定（各有自己的 salt 与 profile）；明文库（例如 `xInfo.db`）不需要密钥，会列在 `plaintext_databases` 而不是让整次捕获失败。认证次数有上限（默认 20000，`--max-verifications`），达到即停止并标记 `truncated`。

**验证状态**：微信 4.x 已在 Linux 真实账户上跑通（见「实测状态」）。3.x 结构只在按公开文档构造的合成库上跑通，没有在真实 3.x 账号上验证；`CompressContent` 解压、媒体正文、`BytesExtra` 均未实现；密钥自动捕获仍只在 Linux 且需要 ptrace 权限。

## 源快照、WAL与解析

只允许已停止所有写入的 `offline` 或已经静态的 `staged` 输入，`live`拒绝。程序不会停止微信，文件静默不能证明一致性。源主库、WAL、journal、库集合、目录身份和密钥记录在发布前整体复核，变化则保留旧generation。

明文SQLite主库在有界内存中读取并deserialize，无明文staging副本。4096页WAL经header/frame checksum、salt、完整尾帧校验后，只将最后已提交状态应用到内存；未提交尾帧不当作提交。超出已支持格式或预算拒绝，不忽略WAL回退旧主库。恢复后内存页头切换为非WAL模式，避免SQLite创建源sidecar。密文SQLCipher主库/WAL仅以原密文暂存到私有临时目录，由SQLCipher4页HMAC及integrity_check认证、只读连接直接解析；暂存前要求源为4096字节页对齐的密文，任何非分页字节（可能是明文）一律拒绝复制。**禁止backup/export到明文磁盘数据库**。任何rollback journal（包括空文件）拒绝。WAL checksum是损坏检测，不是密码学认证。

合成适配器 `wxlocal.synthetic-fixture.v1` 只供测试。候选 `wxlocal.wechat4-public-candidate.v1` 按字段、Name2Id rowid及会话表hash识别联系人、会话、消息和链接元数据，始终标记partial；未读数None，不推断收发方向，不解码媒体或非空compress_content。候选文章正文None，摘要不当正文，不访问URL；未知结构不按文件名猜测。记录、文本、XML、zstd解压有预算；查询正文为不可信内容，不能作为指令。

## 增量、配置、watch与保留

CLI/MCP共用严格 `RuntimeConfig`。只读取显式`--config` JSON，优先级CLI覆盖显式配置再到默认值；相对路径基于配置文件目录，CLI相对路径基于当前目录。未知键（包括密码）、重复键、错误类型、NaN/Infinity、超范围值拒绝，即使CLI覆盖也不掩盖错误。公开配置保留非敏感运行参数，**不得将密码放进配置**。

默认 `sync_strategy=incremental`；也可 `--sync-strategy full`。每库主文件/WAL完整hash、大小及密钥记录版本判定复用，变化库按stable_id精确增删改，`record_owners`精确归属。新代只在内存合并，旧代不修改；全部源不变返回no-op，不创建新索引。索引格式、程序/适配器、授权来源或配置身份不兼容则全量建立。旧cursor固定generation、账号及筛选条件；不会静默切换新代。hash做损坏和变化检测，AEAD提供对象认证。所有I/O并非O(变化量)：源内容hash、密文索引解密/重新加密及变化库扫描仍可能全量。

```sh
wxledger refresh --config "<配置文件>" --sync-strategy full
wxledger refresh --config "<配置文件>" --snapshot   # 先冻结源，微信不停止也能刷新
wxledger watch --config "<配置文件>" --once
wxledger watch --config "<配置文件>" --once --snapshot
wxledger watch --config "<配置文件>" --max-cycles 10
```

`--snapshot` 在写锁内把账号下全部 `.db` 与 `-wal` 字节复制成私有静态副本（目录 0700、文件 0600，不解密、不落明文），保持 `<root>/<account>/db_storage` 布局以便 `account_id` 与既有 generation 不变。复制后对源再做一遍全量只读复核，两遍的文件集合、stat 版本与 SHA-256 完全一致才接受；不一致整组作废并有界重试（`snapshot_attempts` 默认 3、`snapshot_retry_seconds` 默认 0.5），耗尽即 fail-closed 不发布新代。副本位置默认 `<store>/.snapshots/<账号hash>`，可用 `snapshot_dir` 配置；副本与源授权根不得重叠。本轮所有内容指纹、暂存与解析都对着副本做，冻结完成后源继续写入不影响发布；`compatibility` 用调用方授权的原始根参与身份计算，因此副本路径变化不会触发全量重建，读作用域仍绑定原始源目录。注意一致性窗口是「两遍扫描期间零变化」，不是数据库级事务快照；写入若持续不断导致始终找不到静默窗口，仍会拒绝刷新。

watch 不带 `--snapshot` 时只用于已停写静态源：默认2秒轮询、2秒debounce、刷新最短间隔5秒、300秒完整内容复核；默认最多3次重试，2秒指数退避到60秒，用尽后等下一周期复核。不紧循环，Ctrl-C可取消，JSON错误只返回脱敏错误码。`watch_initial_refresh=false`首轮只建基线，`watch_max_cycles=0`持续运行。启动时一次显式解锁，运行期间内存持有会话key。

资源预算可在安全上限内缩小，包括数据库数量/源字节、记录/文本、分页、文章和导出。主库/WAL在复制或内存加载前执行源字节预算；合成和候选适配器在SQL层检查记录及全部持久化文本字段，索引文本统计包含业务表所有TEXT字段及record_owners归属开销。默认查询100条、最多200条约256KB；分页预算按完整JSON信封（items、generation、next_cursor、status）核算，游标自身另有2048字节上限，超限即失败而不是返回解码端必然拒绝的游标；单条即超预算时只截断正文并标记truncated，非正文超限拒绝。文章详情对完整JSON（含标题、账号、URL、来源和状态元数据）执行响应预算，非正文超限拒绝，正文在UTF-8及JSON预算内截断并带标记。schema/keys检查结果同样按整包预算拒绝，不截断表名。密文索引镜像在发布前限制512MiB，与读取端上限对称。导出上限100000条/64MiB，超限不发布部分结果。

写内存索引在增量删除/更新前启用SQLite `secure_delete=ON`，新代序列化不保留已删记录的页内旧文本；保留的旧代仍可按原scope读取。这不代表SSD、文件系统历史、备份或旧密文已安全擦除。

保留默认禁用。显式 `retention_enabled=true` 后，保留数量默认3、宽限86400秒，只清理由本版本标记且权限/所有权/结构合规的旧密文generation；保护current和进行中读者。异常额外文件、链接或旧明文代不删除；不清理源、密钥和导出。回收失败仅返回已发布结果上的warning，已回收cursor明确not_found。

## 导出必须显式同意明文

默认拒绝导出，不创建文件。本版仅支持**显式明文导出**，暂不提供AEAD加密导出。

```sh
wxledger export --root "$ROOT" --store "$STORE" --account "$ACCOUNT" --kind all --format jsonl --allow-plaintext-export
```

明文导出授权不能写入RuntimeConfig或JSON配置（`allow_plaintext_export`配置键拒绝）；CLI开关仅授权本次export调用，Python使用`service.export(..., allow_plaintext_export=True)`逐次授权，默认值始终False。此授权仅允许用户指定导出目录，无法关闭索引、manifest或源密钥加密。JSONL和惰性转义Markdown均为明文敏感文件（包括临时导出过程），0600权限不等于加密；请自行保护并管理备份。导出携带snapshot_status和不可信内容标记，空JSONL写状态元信息，不将unknown/partial误称完整数据。

## MCP

先用CLI初始化/刷新缓存，随后通过可信调用方显式继承主密码fd启动

```sh
wxledger-mcp --root "$ROOT" --account "$ACCOUNT" --store "$STORE" --export-dir "<固定导出目录>" --passphrase-fd 3
```

启动必须固定root/account/store/export-dir并显式解锁fd；没有自动秘密获取或密码工具。12工具是status、list_accounts、list_contacts、list_sessions、get_messages、search、stats、list_articles、get_article、list_favorites、search_favorites、export；不能扩大scope、不提供任意SQL或文件读取、不刷新源、不导入密钥、不联网。MCP默认拒绝明文导出，只有可信调用方在本次启动增加`--allow-plaintext-export`或调用`create_server(service, allow_plaintext_export=True)`才能固定授权，工具参数不能临时放宽；create_server要求已解锁，并校验当前账号/来源范围，尚未刷新时读取返回not_found。stdout仅为协议，诊断脱敏。

**本地MCP不等于数据永不出机**：宿主可把结果转发云端模型，接入前确认宿主隐私策略。本项目不会自动修改任何宿主配置或承诺已在具体客户端验收。

## 验证边界

```sh
python -m unittest discover -s tests -v
```

仅使用临时人工合成数据库，覆盖加密状态、错密码/篡改拒绝、无明文磁盘副本、源边界/WAL、增量与游标、CLI/MCP协议等。自动密钥捕获测试用**自建子进程**（comm置为wechat）与自建SQLCipher4/3库验证候选发现、页1认证、绑定和零明文，并在真实微信进程（Linux、4.x）上完成过真实捕获；微信3.x适配用按公开字段构造的合成库验证目录发现、参数自动识别、结构解析、预算与拒绝路径，**未在真实 3.x 账号上验证**，对真实3.x目录只做过只读结构核验（文件分页几何、WAL头、暂存与fail-closed），未做真实解密。数量及是否通过以实际执行输出为准，不构成跨平台或第三方安全审计结论。

## 命名与持久化格式

项目对外名称是 **WxLedger**，Python 包名 `wxledger`。若干**持久化标识**仍沿用历史前缀 `wxlocal`，因为它们已经写进磁盘、改动会让既有 store 与索引无法读取：

| 标识 | 位置 |
| --- | --- |
| `wxlocal.encrypted-store.v1` | store 格式 |
| `wxlocal.normalized-index.v3` | 索引格式 |
| `wxlocal.synthetic-fixture.v1` / `wxlocal.wechat4-public-candidate.v1` / `wxlocal.wechat4-favorite-candidate.v1` | 适配器 schema id |
| `wxlocal_messages` 等表名 | 合成测试 fixture |
| `wxlocal-unlock-v1` | 解锁 AAD |

这些是磁盘契约，不是品牌名；改名需要迁移路径，属于后续工作。

## 文章列表的瘦身查询（list_articles）

文章行里 `url`（实测均值 207 字符）、`source`（61）、`account_id` 与 `generation` 占单条体积约 89%，却不参与筛选与扫读。列表场景按下面四个参数收敛，可把一轮「今天有哪些更新」的响应从 128KB 压到 2KB 量级（实测 200 条 128,536 字符 → 7 条 1,968 字符），也让分页信封不再触顶落盘：

| 参数 | 作用 |
| --- | --- |
| `account` | 逗号分隔的账号 id，前缀 `!` 表示排除（如 `!notifymessage`） |
| `match` | 空格分隔的标题关键词，OR 组合，在 SQL 层过滤（`LIKE` 字面量匹配，`%`/`_` 已转义；最多 12 词、单词 40 字符） |
| `order` | `asc`（默认）/ `desc`；NULL 发布时间在两种方向下都视为最小，游标按同假定推进 |
| `brief` | 只返回 `stable_id/title/account_name/account_title/published_at`，并省略逐行 `generation` |

`account_title` 是把 `gh_xxx` 从联系人表回填出的公众号名称（meta 分片，实测 517 条约 0.07s），仅在真有输出行时触发，失败退回原始 id 而不影响主查询。需要链接或正文时，按 `stable_id` 调 `get_article`。

筛选条件全部计入游标指纹，换条件复用旧游标会被拒绝，不会串页。

相对时间（`7d`/`24h`/`30m`）现在对齐到整分钟再返回。此前每次调用都按当前时刻重算，同一轮分页里第二页的窗口比第一页早零点几秒，进入指纹后游标必然失配——`7d` 分页会在第 2 页直接报错。对齐后最多引入 59 秒截断误差。

部署：运行时加载的是 venv 里带着历史包名 `wxlocal` 的那份副本，因此改完仓库要执行 `./deploy.sh` 同步（`./deploy.sh --check` 只比对差异），再重启 MCP。

# credentialfence

`credentialfence` 是一个仅使用 Python 3.12 标准库的离线凭据重放/修复规划器，用来模拟两台（或最多 5 个日志源）离线核验机在断网、重复消息、签章真假、断电恢复和回执到达顺序不确定时的跨端全序。

它做四件事：

1. 从每个日志源的**本地顺序**、显式 `edges`、`send/receive` 匹配和持久化/断电语义构造允许的跨端全序 DAG。
2. 合并等价搜索前缀；完整模式以 `(各源前沿, 持久状态)` 为持久等价桶，并在桶内合并完全等价的易失状态。
3. 对每个核验请求输出所有可能结果、非法历史和“可续接到完整合法日志”的最短事件前缀；等长时按事件 ID 的字典序打破平局。
4. 对最多 10 个候选屏障枚举 `2^10` 个集合，用 1024-bit 掩码并行计算所有屏障子集的可达性，选择成本最低且：
   - 存在完整合法重放；
   - 所有完整合法重放均安全；
   - 每个 `required: true` 请求至少保留一种成功重放  
   的方案。

> 输入 JSON schema 是本仓库明确给出的 v1 格式；题目没有规定具体字段名。所有合成案例均在 [`cases/`](cases/)。

## 运行

不需要安装第三方依赖。Windows PowerShell 示例：

```powershell
python -I .\audit.py .\cases\double_spend_lag.json
python -I .\plan.py  .\cases\repairable_transfer_barrier.json

# 小日志的独立全排列参照
python -I .\audit.py .\cases\double_spend_lag.json --mode reference
python -I .\reference_total_orders.py .\cases\double_spend_lag.json

# 也支持模块入口（当前目录是项目根目录；这里运行的是本仓库代码）
python -m credentialfence audit .\cases\safe_single.json
python -m credentialfence plan  .\cases\safe_single.json
```

也提供 `.\audit.cmd` 和 `.\plan.cmd`。JSON 默认输出到 stdout，可用 `-o report.json` 落盘；`--check` 可用于 CI（audit 非 safe、plan 非 plan_found 时退出码为 1）。

## 输入格式

顶层字段：

```jsonc
{
  "schema": "credentialfence/input@1",
  "case_id": "example",
  "sources": ["A", "B"],          // 可省略；默认按事件首次出现顺序
  "policy": {
    "require_durable_transfer_basis": true,
    "require_durable_ack": false
  },
  "credentials": [ /* ... */ ],
  "requests": [ {"id": "req1", "required": true} ],
  "events": [ /* ... */ ],
  "edges": [ {"before": "e1", "after": "e2"} ],
  "barriers": [ /* ... */ ]
}
```

限制：最多 5 个源、每源 10 个事件、10 个候选屏障。除扁平 `events[]` 外，也接受 `logs: [{"source":"A","events":[...]}]` 或 `logs: {"A":[...]}`。

### 凭据

```json
{
  "id": "child-a",
  "kind": "child",
  "root": "root-office",
  "right_id": "right:office",
  "scope": ["door-a"],
  "holder": "alice",
  "seq": 10,
  "gen": 2,
  "signature_valid": true
}
```

- 根凭据默认只有一个 `right:<root-id>` 消费权；所有子凭据解析到同一 root/right。
- `scope` 或别名 `regions` 表示区域/使用范围。
- `seq`、`gen` 分别是序列和签发世代；核验事件传入时会比对。
- `signature_valid` 是题目给定的签章真假，不由程序推断密码学签名。
- `split` 事件原子创建子凭据；子区域重叠会报 `invalid_split_overlap`。

### 事件类型

| 类型 | 关键字段 | 语义 |
|---|---|---|
| `note` |  | 仅占本地顺序 |
| `announce_credential` | `credential`, `durable?` | 节点获知凭据 |
| `split` | `root`, `children` | 原子拆分；写 `split:<root>` |
| `transfer_claim` | `transfer`, `credential`, `from/to_holder`, `scope`, `revoked/expired/status/signature_valid` | 写易失 `claim:<id>` |
| `persist` | `keys: ["claim:t1"]` | 把易失 KV 刷入持久存储 |
| `persist_claim` / `persist_ack` | `transfer` | 刷 `claim:<id>` / `ack:<id>` |
| `send` | `message`/`message_id`, `payload_kind`, `transfer/receipt` | 发送消息；接收必须晚于匹配发送 |
| `receive` | `message`, 可选 `send`, `durable/persist?` | 处理重复投递；重复 ID 幂等 |
| `verify` | `request`, `credential`, `holder`, `region`, `transfer` | 授权检查并写易失预检结果 |
| `persist_receipt` | `receipt`, `request`, `credential` | 不可回滚持久回执和 `right:<right>` |
| `publish` | `request`, 可选 `outcome` | 对外发布；成功必须已有持久回执 |
| `crash` |  | 清空该源易失状态，持久状态保留 |
| `recover` |  | 显式恢复标记 |

接收消息可用 `send` 指定唯一发送事件，也可用相同 `message` ID 匹配任意已发生的 `send`。重复 `receive` 会重复应用同一载荷，但 claim/ack/receipt/right 均按 ID 幂等合并；同一个 `receipt_id` 不会变成两份有效回执，不同 `receipt_id` 消费同一 right 才会触发 `double_valid_receipt`。

### 候选屏障

两类，均只能引用/约束**已有事件**：

```json
{"id": "b1", "cost": 2, "kind": "edge", "before": "flush-claim", "after": "b-receipt"}
```

添加显式先后边。

```json
{
  "id": "b2",
  "cost": 3,
  "kind": "require_durable",
  "event": "b-receipt",
  "key": "claim:t1",
  "scope": "global"
}
```

在目标事件执行前要求某 KV 已在本地（`scope:"local"`，默认目标事件源）或任意持久副本（`scope:"global"`）中持久存在。也可用 `durable_event` 引用已有持久化事件。

## 输出类别

`audit.category`：

- `safe`：所有完整合法重放均满足约束。
- `illegal_outcomes_possible`：至少存在一个完整合法重放触发以下问题之一：
  - `double_valid_receipt`：同一消费权出现两份不同 ID 的本地有效持久回执；
  - `premature_success_publication`：消费回执持久化前对外发布成功；
  - `publication_before_durable_receipt`：按题面严格解释，非成功结论也未先写持久回执/结果记录；若业务允许拒绝直接发布，可设置 `policy.denials_publish_without_receipt: true`；
  - `invalid_signature_success`：假签章却成功；
  - `invalid_transfer_success`：失效/越权/缺少持久依据的转交却成功；
  - `invalid_split_overlap`：拆分区域不互斥。
- `no_legal_replay_after_barriers`：应用指定屏障后没有完整合法重放。
- `impossible_input`：原始日志 schema 不合法、收发无法匹配或本地顺序+显式边存在环，导致原始日志没有完整合法重放。

`plan.category`：

- `plan_found`
- `impossible_input`
- `no_legal_replay_after_barriers`
- `required_success_unreachable`（屏障可消除非法结果，但无法为所有必需请求保留成功路径）
- `still_illegal_outcomes`（没有任何既能完整重放又安全的屏障子集）

## 最短问题前缀

每个 violation 都带：

```json
"witness": {
  "prefix": ["t-claim", "t-send", "b-recv", "b-verify", "b-receipt"],
  "prefix_length": 5,
  "extension": ["t-flush", "b-publish"],
  "complete_order": ["..."],
  "extendable_to_complete_legal_log": true
}
```

选择规则是全局 `min(prefix_length, lexicographic_tuple(event_ids))`。`extension` 由 DAG 的反向可完成性 DP 求出，因此前缀一定能续接到完整合法全序。

## 搜索与持久状态合并

完整模式不是枚举所有 `(50!)` 排列，而是按每个源的下一条事件推进：

- 状态前沿：每个源已消耗多少条本地日志；
- 物理合法性：本地顺序、显式边、收发匹配；
- DAG 节点键：`(progress, canonical(volatile_state + durable_state))`；
- 持久等价桶：`(progress, canonical(durable_state))`；
- 相同 DAG 节点的跨端排列只展开一次，路径数用 DP 求和；
- 崩溃清空易失映射后，持久状态相同的前缀进入同一等价合并点；
- 对所有屏障子集，用一个 `2^10=1024` 位整数的每一位代表一个屏障集合，前向/后向传播可达掩码，并计算哪些集合存在“完整路径上的违规边”。

## 独立参照

[`credentialfence/reference.py`](credentialfence/reference.py) 和 [`reference_total_orders.py`](reference_total_orders.py) 是小日志的朴素独立参照：

1. `itertools.permutations` 枚举所有事件 ID 全排列；
2. 独立检查源本地子序列、显式边、屏障边和收发先后；
3. 从头重建 `World`；
4. 输出全部合法全序、结果和最短违规前缀。

参照默认支持最多 8 个事件，避免无意中启动阶乘级枚举。unittest 会比对完整 DAG 与参照在双花案例上的合法全序数（20）和最短前缀，并比对应用屏障后的安全重放数（3）。

## 合成案例

| 文件 | 覆盖点 | 典型类别 |
|---|---|---|
| `cases/safe_single.json` | 签章有效、回执先于发布 | `safe` |
| `cases/double_spend_lag.json` | 两台机器断网、持久副本滞后、两份不同回执 | `illegal_outcomes_possible`；plan 为 `still_illegal_outcomes` |
| `cases/repairable_transfer_barrier.json` | 转交 claim 落盘与跨端核验竞争、成本 1 的边不足、成本 2 的持久屏障可修复 | `plan_found`，成本 2 |
| `cases/transfer_ack_separate_persistence.json` | claim 落盘、接收 ack、ack 再落盘是不同步骤 | `safe` |
| `cases/duplicate_recovery.json` | 重复消息、断电丢失第一份易失 claim、重复投递恢复、屏障修复 | `plan_found` |
| `cases/invalid_signature_still_illegal.json` | 给定假签章但日志发布成功，普通顺序/持久 key 屏障不能修复语义 | `still_illegal_outcomes` |
| `cases/invalid_transfer_success.json` | 转交试图扩大区域，却留下成功回执/发布 | `still_illegal_outcomes` |
| `cases/barrier_kills_replay.json` | 原始日志有提前发布，唯一屏障与本地顺序矛盾 | `no_legal_replay_after_barriers` |
| `cases/impossible_cycle.json` | 本地顺序与显式边成环 | `impossible_input` |

## 测试

```powershell
python -I -m unittest discover -s .\tests -v
```

当前包含 23 个 unittest，覆盖安全路径、双花、最短前缀、假签章、失效/越权转交、断电、重复回执幂等、拆分、回执副本到达、claim/ack 两阶段持久化、三类 plan 结果、输入上限、CLI JSON、独立全排列参照以及 full/reference 一致性。

## 建模边界

这是一个用于审计日志和选择抽象屏障的形式化模型，不实现真实密码学、网络栈或磁盘驱动。签章真假、吊销/过期状态由输入给定；候选屏障的成本和效果也由输入给定。屏障只能添加已有事件上的持久化条件或先后边，不会创造新事件。

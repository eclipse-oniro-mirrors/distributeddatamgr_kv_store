# KV 故障注入使用指导

root 版真机上，在 KV 数据库数据目录放置一个 JSON 配置文件，即可让指定的 KV
客户端接口返回损坏错误码（`Status::DATA_CORRUPTED` = 27459620，JS 层
15100003），无需真实破坏数据库文件。应用零感知、零代码改动。

## 1. 构建开关

`kv_store.gni`：

```gn
kv_store_fault_injection_enable = (is_ohos && build_variant == "root")
```

- root 版（`//build/common.gni` 的 `build_variant` 默认值就是 `root`，日常
  构建即含 mock 层）：编译真实注入器并定义 `KV_FAULT_INJECTION_ENABLE`，
  注入判定生效；
- user/发布变体（显式 `build_variant="user"`）：宏空展开、注入器源不编译，
  产物零 mock 符号、零行为差异；
- 跨平台（Windows/macOS 等非 OHOS SDK 变体）：`is_ohos` 为假，永不启用。

## 2. 配置文件

固定文件名 `kvdb_fault_inject_config.json`，放在**数据库目录**（即
`Options.baseDir` / `Options` 的数据目录）：

```bash
hdc file send kvdb_fault_inject_config.json /data/app/el2/<area>/database/<bundleName>/
```

按 **storeId** 定向（同一目录下多个 store 互不影响），三类条目：

| 条目 | 键 | 覆盖范围 |
|------|-----|---------|
| open | `"open"` | 打开链路（`getKVStore` 打开即失败） |
| 操作类型 | `"operations"` | put / delete / get / getEntries / getResultSet / transaction / resultSetRead 七族，覆盖族内全部公开重载 |
| 方法名 | `"methods"` | 点名单个方法（Backup、Restore、DeleteBackup、CloseResultSet） |

每条目两个参数（均可缺省）：

- `count`：生效次数。缺省 `-1`（不限）；`0` 永不注入；`N` 注入 N 次后自然恢复；
- `probability`：触发概率（0–100）。缺省 `100`。**概率未命中不消耗次数**。

语义规则：

- 配置文件支持**备注**：`//` 行注释、`/* */` 块注释、`#` 行注释（含闭合括号后的尾部备注）均被解析器剥离，不影响功能；字符串值内的 `//` 等字符不受影响；
- 同一方法同时命中方法名级与操作类型级条目时，**方法名级参数生效**（细粒度
  覆盖粗粒度）；
- 事务/结果集的 Close 类方法**不在读取类别内**（保证资源可释放），仅可经
  `methods` 点名注入；
- 配置在**库打开链路读取**：运行中修改配置不影响已打开的 store，重新打开
  后生效；
- 预算（count/概率状态）为进程内存态：多进程各自独立，不持久化；
- 配置解析失败/文件过大（>1MB）/条目越界：fail-safe，视同未配置。

## 3. 行为效果

- 命中时接口直接返回 `Status::DATA_CORRUPTED`，**不执行真实数据库操作**
  （纯注入）：数据不变更、游标不推进、事务不提交、备份/同步不执行；
- open 注入：打开在数据库被触碰前失败，错误码沿既有失败上报链
  （`KVDBFaultHiViewReporter` → `DATABASE_CORRUPTED` HiSysEvent）传播——
  JS 应用会按既有逻辑以 `rebuild=true` 自动重试一次（见第 5 节警示）；
  **open 的预算每次打开尝试独立重置**（短生命周期注入器）：
  配置文件在场期间每次打开都会失败（count 不跨尝试累计，仅
  `count: 0` 表示永不注入、`probability` 每次独立抽样），恢复方式为**删除
  配置文件**；
- 结果集读取注入：查询返回的结果集被包裹，读取方法返回失败语义
  （bool 型 false、Status 型 DATA_CORRUPTED、计数型 INVALID_COUNT），游标
  不动，Close 可用；
- 恢复：数据面条目次数耗尽后接口自然恢复；open 条目删除配置文件后恢复；
  或整体删除配置文件并重开库。

## 4. 演练可观测性

注入命中输出区分性限频日志（TAG: **`KV_FAULT_INJECT`**，含匿名化
storeId 与命中条目，每 100 次命中一条）。联网 root 设备演练后，按该 TAG
过滤故障上报，即可将演练信号与真实损坏上报区分。

## 5. open 注入演练警示（重要）

JS 应用对 `DATA_CORRUPTED` 会自动走一次 `rebuild=true` 重试（既有链路），
若引擎侧允许删除重建，**健康库会被真实删除重建**。open 注入演练请遵循：

- 仅在可丢弃数据的数据库上演练；或
- 通过 inner 层入口验证（不触发 JS 层重试）；或
- 关闭自动重建（`Options.rebuild = false`）后演练。

## 6. 扩展规则

新增注入点/操作族的维护规则：

1. 新操作族：`KvFaultOp` 枚举 + `OpKeyToEnum` 键映射 + 装饰器覆盖方法携带
   守卫宏 + 漏斗目录用例；
2. 新注入点：一律经 `KV_FAULT_INJECT_HIT/METHOD/WRAP` 宏（直接调用注入器
   判定会在 user 版链接失败）；
3. 配置 schema 变更只改 `kv_fault_injector.cpp` 内的解析结构，并同步本
   文档与 `kvdb_fault_inject*_test.cpp`。

## 7. 相关文档

- 配置示例：`docs/kvdb_fault_inject_config.example.json`
- 需求与设计：design-docs 仓 `codespec/changes/distributeddatamgr_kv_store/
  20260927984474/`

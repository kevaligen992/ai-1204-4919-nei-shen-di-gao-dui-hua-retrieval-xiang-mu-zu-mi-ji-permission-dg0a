# 规格与数据契约（SPEC）· audit_rag_vault

本文档定义 `audit_rag_vault` 七个独立模块之间的数据契约、数学评分公式、状态不变量、误差容限以及异常原因码清单。

---

## 1. 模块依赖有向无环图（DAG）

- **底层基础设施**：`src/audit_rag_vault/core/vault_wal_db.py`（SQLite WAL 连接、UTC ISO-8601 解析、SHA-256 稳定摘要、原子 JSON 落盘、策略加载）
- **Level 0（相互独立）**：
  - `M1 workpaper_chunk_indexer`
  - `M2 followup_intent_tracker`
  - `M3 clearance_acl_gate`
  - `M5 revision_expiry_chain`
- **Level 1**：
  - `M4 dual_evidence_retriever` → 仅通过公开契约/服务门面引用 `M1`, `M3`, `M5`
- **Level 2**：
  - `M6 citation_span_verifier` → 仅通过公开契约/服务门面引用 `M1`, `M4`
- **Level 3**：
  - `M7 audit_rag_journal` → 仅通过公开契约引用 `M2`, `M4`, `M6`
- **跨模块溯源切面 `report_provenance`**：
  - 由 `cli.py` / `api.py` 编排，共享同一 SQLite WAL；自身不导入 M5/M7 私有实现，只持久化问询回执、直引边与废止背书。
  - M5 的 `RevisionExpiryChainService` 通过 `add_revocation_listener` 暴露撤销观察者钩子；引擎将该钩子接到 `HistoricalReportProvenanceService.adjudicate_revocation`，保证 API、CLI 与直接服务调用的撤销实时联动口径一致。

跨模块导入严禁穿透目标子包私有算法实现文件，所有编排由 `cli.py` 与 `api.py` 串联。

---

## 2. 核心数据结构与字段约束

### 2.1 底稿切片与原文偏移（M1）

- 切片与词元统一使用半开字符区间 `[char_start, char_end)`，索引基准为原始未改写字符串 `raw_text`。
- 不变量：对任意 `IndexedChunk` 与 `OffsetToken`，严格满足：
  - `0 <= char_start < char_end <= len(raw_doc)`
  - `raw_doc[chunk.char_start : chunk.char_end] == chunk.raw_text`
  - `raw_doc[tok.char_start : tok.char_end] == tok.raw_surface`
- 字符级 NFKC 映射表 `span_map[i] = (raw_start, raw_end)` 将任意归一位点回溯至原文簇边界（含组合重音 `e + U+0301`、全角金额 `￥１，２８０，５００．００` 与 Emoji `📌`）。

### 2.2 多轮意图状态与束搜索改写（M2）

- 长度归一化目标（Wu Penalty）：
  $$\text{score}(y) = \frac{\sum_{t=1}^{L} \log P(y_t) + \gamma L}{\left(\frac{5 + L}{6}\right)^\alpha}, \quad \alpha \ge 0$$
- 防重复约束：候选扩展阶段同时阻止词项重复、连续复读与 `no_repeat_ngram_size`-gram 重复循环。
- 序列槽位标注（Viterbi BIO）：标签集 `{O, B-SUBJ, I-SUBJ, B-TOPIC, I-TOPIC, B-PERIOD, I-PERIOD}`，对非法转移（`O -> I-*` 或 `B-X -> I-Y (X != Y)`）施加硬掩码 `-1e9`。

### 2.3 项目组密级与半开授权窗（M3）

- 密级偏序：`PUBLIC (0) < INTERNAL (1) < CONFIDENTIAL (2) < CORE_WORKPAPER (3)`。
- 授权窗采用严格半开区间 `[grant_start, grant_end)`（UTC 规范化）：
  - 生效条件：`not revoked and grant_start <= query_ts < grant_end`
  - 相邻窗 `[t0, t1)` 与 `[t1, t2)` 在接缝时刻 `t1` 仅激活后一段，无重算亦无空窗。
- 前置裁剪原则：所有不满足项目范围 `engagement_id`、密级等级或授权时间窗的底稿必须在 BM25 与向量计算之前剔除，不参与 IDF 统计与排序。

### 2.4 底稿修订链、生效窗与缓存指纹（M5）

- 状态枚举：`DRAFT | ACTIVE | SUPERSEDED | REVOKED`。
- 环检测（DFS 三色标记）：对 `revision_id -> supersedes_id` 边集检测自环与多跳环，发现即抛 `REVISION_CYCLE_DETECTED` 并附环路径。
- 生效窗重叠拦截：同一 `workpaper_id` 下任意两条 `ACTIVE` 修订的半开窗 `[s1, e1)` 与 `[s2, e2)` 若满足 `max(s1, s2) < min(e1, e2)` 即抛 `REVISION_WINDOW_OVERLAP`；首尾相接 `e1 == s2` 允许。
- 缓存失效指纹：
  $$\text{composite\_key} = \text{SHA256}(\text{code\_version} \parallel \text{policy\_digest} \parallel \text{lineage\_digest})$$
  下游检索缓存键额外并入 `acl_digest` 与 `config_digest`，任一版本替代/撤销、授权变更或超参修改即自动失效重算。

### 2.5 双路 RRF 秩融合与 IPS 纠偏（M4）

- 词法通道：在通过 M3 与 M5 前置过滤的活跃授权切片子集上计算 Okapi BM25（科目代码匹配加权 `2.4x`）。
- 语义通道：基于 BLAKE2b 确定性特征哈希与审计概念轴投影至 `D=64` 维 L2 单位向量计算余弦相似度。
- 秩融合与逆倾向纠偏：
  $$\text{RRF}(d) = \frac{w_{\text{lex}}}{k_{\text{rrf}} + r_{\text{lex}}(d)} + \frac{w_{\text{sem}}}{k_{\text{rrf}} + r_{\text{sem}}(d)}$$
  $$\text{IPS}(d) = 1 + \beta \cdot \ln\!\left(\min\!\left(3.0,\, r_{\text{exp}}(d)^{\gamma_{\text{ips}}}\right)\right) \cdot \mathbb{I}[\text{lex}(d)>0 \land \text{sem}(d)>0]$$
  由于秩序与正负符号门控对任意正尺度乘子 $c > 0$ 不变，将词法或语义原始分放大 `250x` 后融合排序严格一致。

### 2.6 逐句引用核验、温度校准与 OOD 拒识（M6）

- 温度缩放概率：$\hat{p} = \sigma(z / T)$，其中 $T > 0$ 通过最小化二元负对数似然（NLL）拟合，显著降低期望校准误差（ECE）：
  $$\text{ECE} = \sum_{b=1}^{B} \frac{|I_b|}{N} \left|\text{acc}(I_b) - \text{conf}(I_b)\right|$$
- 自由能 OOD 指标：$E(z_1,\dots,z_k) = -T \log \sum_i \exp(z_i / T)$，当 $E > \tau_{\text{ood}}$ 或 $\hat{p} < p_{\min}$ 或词项覆盖不足时明确拒识。
- 数值核验：开启 `strict_numeric_match` 时，输出句中出现的全部规范化金额与百分比必须在所引原文片段中逐项存在。

### 2.7 合规台账与零泄密断言（M7）

- 零泄密不变量：
  $$(\text{cited\_revisions} \cup \text{returned\_hits}) \cap (\text{blocked\_revisions} \cup \text{pruned\_revisions}) = \emptyset$$
- 违反零泄密断言时拒绝写入台账并抛出 `COMPLIANCE_LEAKAGE_VIOLATION`。
- 导出采用「同目录临时文件 + `fsync` + `os.replace`」原子替换，避免半写入损坏文件。

### 2.8 历史报告溯源裁定、废止波及链与问询号幂等（跨 M5/M7 的 `report_provenance`）

- **裁定口径**：历史核验报告是出具时点、授权窗与版本状态下的不可变归档证据。事后撤销底稿时：
  1. 不回溯改写 `audit_rag_journal.report_payload`，也不把整份历史报告全局置为 `VOID`；
  2. 不把联动降级为没有确定结论的 `PENDING_REVIEW` 提示；
  3. 立即生成确定性的 `RevocationImpactNotice`，在受影响报告回执、`GET /api/journal`、`GET /api/provenance/reports` 与原子导出中追加 `DIRECT_CITATION_SOURCE_REVOKED_AFFECTED` 溯源背书。
- **波及范围严格等于精确直引边**：`report_citation_edges(report_id, revision_id)` 仅来自核验通过的 `VerificationReport.cited_revision_ids` 及其 `CitationSpan`。撤销 `R` 时只选择 `revision_id = R` 的报告/结论；**不**沿 `supersedes_id` 替代链向上或向下扩散。仅引用替代稿、同工作底稿其他版本或检索命中但未被核验引用的报告均不进入 `affected_reports`。
- **受波及结论粒度**：每条 `AffectedHistoricalConclusion` 包含 `report_id`、`inquiry_id`、`conclusion_id`、`sentence_index`、原句文本、被撤销 `revision_id`、工作底稿、报告查询时间与原始 `CitationSpan`；状态固定为 `SOURCE_REVOKED_STALE_HISTORICAL_CONCLUSION`，含义是“该历史结论在出具时成立，但当前来源已废止，不得作为现行依据复用”。
- **回执字段**：`POST /api/query` 可携带 `inquiry_id`（兼容 `inquiry_no`、`inquiry_number`、`query_id`、`request_id`、`idempotency_key`）。首次请求落一条 `inquiry_report_receipts` 与一条合规台账记录；超时重试携带同一问询号和同一请求指纹时，直接返回首次报告，响应中 `idempotent_replay=true`、`entry_id/report_id` 不变，不重跑改写/检索/核验，不新增台账行，不递增查询/记账计数。
- **幂等冲突**：同一 `inquiry_id` 携带不同请求指纹时返回 HTTP 409 与 `IDEMPOTENCY_KEY_CONFLICT`，不得用新载荷覆盖原回执。
- **过期稿名额隔离**：`resolve_active_at(query_ts)` 将 `ACTIVE` 但不在半开生效窗 `[effective_start, effective_end)` 的版本标记为 `REVISION_OUT_OF_EFFECTIVE_WINDOW`；M4 在 BM25/向量评分与 `top_k` 截断之前剔除这些 chunk，并在 `RetrievalResponse.expired_revision_ids/expired_rejected_count` 中显式返回。过期稿不参与 IDF/秩计算，也不占用 `top_k` 名额。

---

## 3. 错误码与拒识码表

| 代码 | 所属模块 | 触发条件 |
|---|---|---|
| `INVALID_TIMESTAMP` | core | 非法 ISO-8601 时间戳格式 |
| `INVALID_GRANT_WINDOW` | M3 | 授权窗 `grant_end <= grant_start` |
| `ENGAGEMENT_SCOPE_MISMATCH` | M3 | 底稿不属于当前审计项目组 |
| `GRANT_WINDOW_EXPIRED` | M3 | 查询时刻位于授权窗右端点或之后 |
| `GRANT_REVOKED` | M3 | 对应授权记录已撤销 |
| `INSUFFICIENT_CLEARANCE_LEVEL` | M3 | 底稿密级高于审计师有效最高密级 |
| `REVISION_CYCLE_DETECTED` | M5 | 修订替代链存在自环或多跳环 |
| `REVISION_WINDOW_OVERLAP` | M5 | 同底稿存在两条生效窗重叠的活跃修订 |
| `ABSTAIN_UNAUTHORIZED` | M6 | 提问涉及越权密级或过期授权窗底稿 |
| `ABSTAIN_SUPERSEDED_ONLY` | M6 | 提问指向已替代或已作废底稿版本 |
| `ABSTAIN_OOD_LOW_CONFIDENCE` | M6 | 校准后置信度不足或域外问题触发拒识 |
| `ABSTAIN_UNGROUNDED_CLAIM` | M6 | 候选陈述存在数值篡改或原文偏移不匹配 |
| `IDEMPOTENCY_KEY_CONFLICT` | report_provenance | 同一问询号 `inquiry_id` 重试时请求指纹与首次回执不同 |
| `COMPLIANCE_LEAKAGE_VIOLATION` | M7 | 台账落盘前检测到越权或失效版本泄密 |

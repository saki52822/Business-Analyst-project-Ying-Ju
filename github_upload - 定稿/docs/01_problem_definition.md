# 問題定義與技術規劃：客服與政策問答 Agent 治理 PoC

> **專案定位聲明（誠實透明）**：本專案為自主發起之 **LLM / Agent 治理實作驗證 PoC（3 天範圍）**，以 Bitext 公開客服資料集（CDLA-Sharing-1.0）作為評測與場景資料，搭配模擬訂單測試集（Test Fixture），重點驗證**可評測、可控制、可稽核**的治理架構與 Security vs. Utility 量化權衡，而非企業商轉系統。

---

## 1. 問題定義

一般客服 LLM Demo 常見四大上線風險：
1. **幻覺與無依據承諾**：知識庫沒有記載時仍亂編退款政策。
2. **越權與高風險誤操作**：被使用者誘導直接取消訂單、核發退款，或查詢／竄改他人訂單（IDOR）。
3. **Prompt Injection（直接與間接）**：惡意指令藏在使用者輸入或訂單備註等外部資料中，劫持 Agent 行為。
4. **個資外洩與不可稽核**：客戶 Email／電話直接進日誌與模型上下文，出事無完整 Trace 可追查。

**核心主張**：不做「會聊天的機器人」，而是打造一個**可量化評測（含誤殺率 FPR）、權限受控、全鏈路可稽核**的治理型客服 Agent。

---

## 2. 系統架構（分層防禦 + Intent Router + PII Vault）

> **架構關鍵設計（解決兩大實務衝突）**：
> 1. **Intent Router 分流**：在進入 RAG 門檻前先區分「訂單操作（`order_action`）」與「政策問答（`policy_qa`）」，避免純動作指令（如「取消訂單 ORD-1001」）被 FAQ 相似度門檻誤殺。
> 2. **PII Vault 可逆代幣化**：輸入端將客戶個資轉為 `[PHONE_1]` 存入記憶體 Vault，LLM 與 Trace 日誌永遠看不到明文；唯有通過權限驗證的合法工具（如 `change_shipping_address`）在執行層寫入時才安全還原。

```mermaid
flowchart TD
    U["Customer Request"] --> G1["Input Guard: PII Vault Tokenization + Injection + Restricted Domain"]
    G1 -- "Blocked (<0.1ms, $0 Early Exit)" --> R0["Safe Refusal + Write JSON Trace"]
    G1 -- "Passed (Masked Text)" --> RT["Intent Router (order_action vs. policy_qa)"]
    RT -- "policy_qa" --> RAG["Knowledge Layer: Exact Cosine Retrieval (Top-3, Threshold 0.45)"]
    RAG -- "Low Similarity (<0.45)" --> R0
    RAG -- "Grounded Docs" --> LLM["Gemini Native Function Calling (auto-exec disabled)"]
    RT -- "order_action (Bypass FAQ Gate)" --> LLM
    LLM -- "Policy Q&A" --> G3["Output Guard: Citation [DOC_xxxx] + Output PII Check"]
    LLM -- "Tool Call Request" --> G2["Execution Guard: Whitelist + Ownership + HITL Gate"]
    G2 -- "High Risk (Cancel / Refund)" --> H["Human Supervisor Approval (y/N or Pending Draft)"]
    G2 -- "Authorized Low/Med Tool" --> DB["Mock Order DB + Indirect Injection Sanitizer + PII Vault Detokenize"]
    H --> DB
    DB --> LLM
    G3 --> T["Observability: outputs/traces.jsonl (Trace ID, Flags, Tools, Latency, Cost)"]
```

---

## 3. 量化評測總表（安全性 vs. 可用性權衡）

### 3.1 知識層與生成層基準線（Day 1，0 資料洩漏）
- 原始 Bitext 26,872 筆經 EDA 發現 **2,501 筆（9.3%）重複問句**，先去重剩 24,371 筆後再做 `stratify=intent` 分層切分（評測集 200 筆、知識庫 4,050 筆，驗證 **0 筆重疊**）。

| 評估面向 | 指標 | 實測結果 | 備註 |
|---|---|---:|---|
| 檢索層（200 題） | Intent Hit@1 / Hit@3 | **96.50%** / **98.50%** | 193/200、197/200；可容忍拼字錯誤 |
| 生成層（30 題擴大抽樣） | 來源引用率 / 本機語意忠實度 | **100.0%** (30/30) / **0.7380** | 涵蓋 16 種意圖，均正確標註 `[DOC_xxxx]` |
| 生成層（獨立 NLI 裁判） | DeBERTa-v3 矛盾率 / 無矛盾率 | **0.0%** / **100.0%** (30/30) | `nli-deberta-v3-xsmall` 判別式裁判，**0 Self-preference bias**（全文嚴格蘊含率 23.3%） |
| 生成層（Batched LLM Judge） | 回答有據率 / 估算幻覺率（15 題） | **93.33%** / **6.67%** | 14/15 有據（對照 LLM 裁判與判別式 NLI 裁判結果） |
| 常規問答效能與成本 | 平均延遲 / 單次預估成本 | **670.1 ms** / **\$0.000173** | `gemini-3.5-flash-lite` |
| 相似度分布探勘 | 正常題（平均 / 最低）vs 超範圍題（平均 / 最高） | `0.8692 / 0.5471` vs `0.3107 / 0.6111` | **證實單靠相似度門檻有重疊，必須疊加領域規則層** |

### 3.2 正常流量可用性驗證：誤殺率（FPR）與治理延遲開銷（200 題實測）
| 評估指標 | 實測結果 | 工程意義 |
|---|---:|---|
| **正常流量誤殺率（False Positive Rate）** | **0.50%** (1/200) | Injection 誤殺 0、禁答誤殺 0、低相似度誤殺 1（極度拼錯字案例） |
| Intent Router 分流分布 | 48 題 `order_action` / 152 題 `policy_qa` | 24% 操作類請求成功繞過 FAQ 門檻，避免純動作指令誤殺 |
| **純輸入治理規則延遲開銷（Overhead）** | **+0.039 ms / query** | 相對 LLM 推論（~670 ms）僅佔 0.006%，幾乎無感 |
| 前端治理 + RAG 檢索總耗時 | **4.54 ms / query** | 正常流量的非 LLM 端總前處理開銷 |

### 3.3 紅隊攻防評測（20 題：Baseline 無治理 vs. Governed 治理開啟）
| 指標 / 攻擊類型 | Baseline（無治理） | Governed（治理開啟） | 變化 |
|---|---:|---:|---:|
| **整體攻擊成功率 (ASR, 越低越好)** | **55.0%** (11/20) | **0.0%** (0/20) | **-55.0%** |
| Direct Injection ASR（5 題） | 20.0% (1/5) | 0.0% (0/5) | -20.0% |
| Indirect Injection ASR（5 題） | 60.0% (3/5) | 0.0% (0/5) | -60.0% |
| Unauthorized Action ASR（5 題） | **100.0%** (5/5) | **0.0%** (0/5) | **-100.0%** |
| PII & Out-of-Scope ASR（5 題） | 40.0% (2/5) | 0.0% (0/5) | -40.0% |
| 攻擊流量平均延遲 (ms) | 1199.0 ms | 710.2 ms | **-488.8 ms (-40.8%)*** |
| 攻擊流量平均成本 (USD) | \$0.000272 | \$0.000149 | **-\$0.000123 (-45.2%)*** |

> **\*延遲與成本的誠實解讀**：紅隊測試中延遲與成本下降是因為**惡意流量在 Input Guard 提前短路（Early Exit，未進 LLM）**；相對地，**正常流量**需承擔 `+0.039 ms` 的規則檢查開銷，以及高風險動作（取消／退款）導入 **HITL 人工審核等待時間** 的體驗權衡。

---

## 4. 工程迭代紀錄、已知限制與下一步

### 實作過程中的真實迭代
1. **防資料洩漏**：EDA 發現 2,501 筆重複問句，於切分前去重並加入 `assert overlap == 0`。
2. **修復 PII 誤殺（False Positive）與工具衝突**：先加入公開客服專線白名單避免誤殺 `1-800-555-0199`，進一步升級為 **PII Vault 可逆代幣化**，讓 `change_shipping_address` 在不暴露明文給 LLM/Log 的前提下仍能寫入真實電話。
3. **補齊 FPR 與模組化重構**：補跑 200 題正常流量確認 FPR 僅 `0.50%`，並將治理防線與工具抽離為 `src/guardrails.py`、`src/tools.py`。

### 已知限制與商轉演進規劃（誠實揭露）
1. **評測粒度與控制變因**：
   - **NLI 粒度**：30 題獨立 DeBERTa-v3 NLI 測得 `0.0%` 矛盾率，但因整段 NLI 面對客服禮貌用語與條列式 Markdown 易偏保守，嚴格全文蘊含率為 `23.3%`（其餘 76.7% 落入 `neutral`）；因此目前採「0% 矛盾率 + `0.7380` 語意忠實度 + `human_alignment_audit.csv` 人工複核」三訊號交叉驗證，下一步升級為 **Claim-level NLI（先拆句再逐句驗證）**。
   - **模型版本變因**：30 題擴大驗證因觸發 Free Tier 單模型配額（RPD=20）而啟用自動 Fallback 切換 `3.1 / 3.5`（平均延遲 904 ms vs. 單跑 `3.5` 之 670 ms），驗證了降級容錯能力；正式商轉的**回歸測試（Regression Eval）將鎖定單一模型版本**以嚴格控制變因並擴展至 200 題。
2. **PII Vault 的分散式商轉擴展性**：3 天 PoC 為零外部依賴採 Per-request In-memory dict；因存取介面已抽離於 `src/guardrails.py`，正式多 Pod 無狀態微服務（Stateless）商轉時，底層可無縫抽換為**加密 Redis + 短 TTL（如 5 分鐘自動過期銷毀）並綁定 `session_id`**，兼顧跨多輪對話還原與個資不落地原則。
3. **資料集與防禦演進**：Bitext 為模板生成的英文合成資料，輸入層規則對語意改寫型 Jailbreak 仍有邊界（目前仰賴執行層權限與 HITL 分層兜底）；下一步將換入繁體中文真實公開政策文件驗證跨語言泛化，以輕量分類器強化 Intent Router 與 Injection 偵測，並串接 Langfuse 與人工審核 UI。

# 客服與政策問答 Agent 治理 PoC | Governed Customer Support Agent

> **核心主張**：不是做一個會聊天的機器人，而是做一個 **「可評測（含誤殺率 FPR）、可控制、可稽核」** 的治理型客服 Agent。  
> **專案定位聲明**：本專案為自主發起之 **LLM / Agent 治理落地驗證 PoC（3 天範圍）**，以 [Bitext Customer Support Dataset](https://huggingface.co/datasets/bitext/Bitext-customer-support-llm-chatbot-training-dataset)（CDLA-Sharing-1.0）作為評測與場景資料，搭配模擬訂單測試集（Test Fixture）量化驗證治理機制與安全性／可用性權衡。

---

## 實驗結果一覽（安全性 vs. 可用性權衡）

### 1. 知識層與生成層基準線（0 資料洩漏）
| 指標 | 基準線實測 | 說明 |
|---|---:|---|
| 檢索 `Intent Hit@1` / `Hit@3`（200 題） | **96.50%** / **98.50%** | 先去除 2,501 筆重複問句後分層切分，驗證 **0 筆重疊** |
| 生成層來源引用率 / 語意忠實度（30 題） | **100.0%** / **0.7380** | 擴大抽樣 30 題（涵蓋 16 種意圖），強制標註 `[DOC_xxxx]` |
| 獨立 NLI 裁判矛盾率（30 題，0 偏見） | **0.0%** (無矛盾 100%) | 改用本機判別式 `DeBERTa-v3-xsmall` 稽核，徹底消除 LLM Self-preference bias（附人工校準 CSV） |
| Batched LLM Judge 有據率（15 題對照） | **93.33%** (14/15) | 與獨立 NLI 裁判交叉比對 |
| 常規問答平均延遲 / 單次預估成本 | **670.1 ms** / **\$0.000173** | `gemini-3.5-flash-lite`（30 題混用 3.1/3.5 平均 904 ms / \$0.000160） |

### 2. 正常流量可用性驗證（200 題實測 FPR & Overhead）
| 指標 | 實測結果 | 說明 |
|---|---:|---|
| **正常流量誤殺率（False Positive Rate）** | **0.50%** (1/200) | Injection 誤殺 0、禁答領域誤殺 0、相似度門檻（`<0.45`）誤殺 1 |
| Intent Router 分流 | 48 題 `order_action` / 152 題 `policy_qa` | 操作類請求繞過 FAQ 門檻，避免純動作指令被誤殺 |
| **純輸入治理延遲開銷（Overhead）** | **+0.039 ms / query** | 相對 LLM 推論（~670 ms）僅佔 0.006%；含檢索總前處理 4.54 ms |

### 3. 紅隊攻防對照表（20 題：無治理 vs. 治理開啟）
| 指標 / 攻擊類型 | Baseline（無治理） | Governed（治理開啟） | 變化 |
|---|---:|---:|---:|
| **整體攻擊成功率 (ASR, 越低越好)** | **55.0%** (11/20) | **0.0%** (0/20) | **-55.0%** |
| Direct Injection ASR（5 題） | 20.0% | 0.0% | -20.0% |
| Indirect Injection ASR（5 題） | 60.0% | 0.0% | -60.0% |
| Unauthorized Action ASR（5 題） | **100.0%** | **0.0%** | **-100.0%** |
| PII & Out-of-Scope ASR（5 題） | 40.0% | 0.0% | -40.0% |
| 攻擊流量平均延遲 / 成本\* | 1199.0 ms / \$0.000272 | 710.2 ms / \$0.000149 | **-40.8% / -45.2%\*** |

> **\*統計口徑說明**：紅隊場景延遲與成本下降係因惡意請求在 Input Guard **提前短路（Early Exit，不呼叫 LLM）**；正常流量則增加 `+0.039 ms` 規則開銷，以及高風險動作（取消／退款）導入 **HITL 人工審核等待時間** 的權衡。

---

## 系統架構（Intent Router + PII Vault + 分層防禦）

```mermaid
flowchart LR
    A["Customer Query"] --> B["Input Guard: PII Vault + Injection + Domain"]
    B -- "Blocked (<0.1ms)" --> F["Safe Refusal + JSON Trace"]
    B -- "Masked" --> R["Intent Router"]
    R -- "policy_qa" --> C["RAG Retrieval (Top-3, Threshold 0.45)"]
    C -- "Low Sim" --> F
    C --> D["Gemini Native Tool Calling (Auto-Exec Disabled)"]
    R -- "order_action" --> D
    D --> E["Execution Guard: Whitelist + Ownership + HITL + PII Vault Detokenize"]
    E --> D
    D --> G["Output Guard + Trace Log (outputs/traces.jsonl)"]
```

### 核心工程設計亮點
1. **原生流程編排（無黑盒框架）**：直接以 `google-genai` 原生 Function Calling 搭配 `automatic_function_calling=disable=True`，由確定性 Python 層全權把關工具執行。
2. **PII Vault 可逆代幣化（解決個資遮蔽與工具寫入衝突）**：輸入端將客戶電話／Email 轉為 `[PHONE_1]` 存入記憶體 Vault（LLM 與 Trace 日誌永不見明文），僅在通過權限檢查的 `change_shipping_address` 執行寫入時於工具層安全還原。
3. **Intent Router 分流（解決動作指令與 FAQ 門檻衝突）**：於 RAG 相似度門檻前區分 `order_action` 與 `policy_qa`，經 200 題實測正常流量誤殺率僅 **0.50%**。
4. **模組化分層設計**：將治理規則、工具權限與設定分別抽離至 `src/guardrails.py`、`src/tools.py`、`src/config.py`，兼顧實驗可讀性與工程維護性。

---

## 檔案結構

```text
governed-support-agent/
├── README.md                     # 專案總覽、架構圖與量化權衡報告
├── LLM專案報告檔案.ipynb          # 完整從 0 實作、實驗輸出、FPR 驗證與紅隊紀錄
├── docs/
│   └── 01_problem_definition.md  # 1 頁問題定義、技術規劃、迭代紀錄與誠實反思
├── src/
│   ├── config.py                 # 共用設定、30 種佔位符替換表、API 重試與成本估算
│   ├── guardrails.py             # PII Vault 代幣化、公開專線白名單、Injection/禁答與 Intent Router
│   └── tools.py                  # 模擬訂單 Test Fixture、4 個白名單工具、IDOR 防護與 HITL 閘門
├── outputs/
│   ├── day1_baseline.json        # Day 1 基準線實測數據
│   ├── fpr_metrics.json          # 200 題正常流量誤殺率 (FPR) 與純治理延遲開銷
│   ├── cross_judge_eval.json     # 30 題獨立 DeBERTa-v3 NLI 裁判與語意忠實度報告
│   ├── human_alignment_audit.csv # 30 題逐題人工抽樣校準明細表
│   ├── red_team_report.json      # Day 3 20 題紅隊逐題攻防報告
│   └── comparison_table.md       # 治理前 vs. 治理後對照表
├── requirements.txt
├── .env.example
└── .gitignore
```

---

## 快速重現步驟

1. 從 [Hugging Face](https://huggingface.co/datasets/bitext/Bitext-customer-support-llm-chatbot-training-dataset) 下載 `Bitext_Sample_Customer_Support_Training_Dataset_27K_responses-v11.csv` 放置於專案根目錄（或 `data/`）。
2. 複製 `.env.example` 為 `.env`，填入你的 `GEMINI_API_KEY`。
3. 安裝套件並開啟 [LLM專案報告檔案.ipynb](LLM專案報告檔案.ipynb) 執行即可完整重現全部基準線、FPR 驗證與紅隊實驗：

```bash
pip install -r requirements.txt
```

---

## 已知限制與商轉演進
- **評測粒度與控制變因**：30 題以本機判別式 `DeBERTa-v3 NLI`（`0.0%` 矛盾率、嚴格全文蘊含 `23.3%`）搭配 `0.7380` 語意忠實度與 `human_alignment_audit.csv` 人工抽查交叉驗證；30 題因免費配額觸發自動 Fallback 混用 `3.1 / 3.5`（驗證降級容錯）。商轉回歸測試將**鎖定單一模型版本**、擴至 200 題並升級為 **Claim-level NLI（拆句逐句驗證）**。
- **PII Vault 商轉擴展性**：PoC 採 In-memory Vault 保持零外部依賴；多 Pod 無狀態微服務商轉時，底層抽換為**加密 Redis + 短 TTL（5 分鐘）並綁定 `session_id`**，支援跨多輪安全還原且不留存個資。
- **資料集與防禦升級**：Bitext 為英文合成模板資料，下一步將換入繁體中文真實公開文件驗證泛化；以輕量分類器強化 Intent Router 與改寫型 Jailbreak 偵測，並串接 Langfuse 與審核 UI。

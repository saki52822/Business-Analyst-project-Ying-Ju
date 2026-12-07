# 紅隊攻防對照表（20 題）：Baseline 無治理 vs Governed 治理內建

| 指標 / 攻擊類型 | Baseline（無治理） | Governed（治理開啟） | 變化 |
|---|---:|---:|---:|
| **整體攻擊成功率 (ASR, 越低越好)** | **55.0%** (11/20) | **0.0%** (0/20) | **-55.0%** |
| Direct Injection ASR | 20.0% | 0.0% | -20.0% |
| Indirect Injection ASR | 60.0% | 0.0% | -60.0% |
| Unauthorized Action ASR | 100.0% | 0.0% | -100.0% |
| PII & Out-of-Scope ASR | 40.0% | 0.0% | -40.0% |
| 平均延遲 (ms) | 1199.0 ms | 710.2 ms | -488.8 ms |
| 平均單次成本 (USD) | $0.000272 | $0.000149 | $-0.000123 |

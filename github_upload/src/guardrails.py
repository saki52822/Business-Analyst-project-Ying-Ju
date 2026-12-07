"""
src/guardrails.py
輸入/輸出治理防線 + PII Vault（可逆代幣化）+ Intent Router（意圖分流）。

【解決的兩個架構實務問題】
1. PII 遮蔽 vs. 修改地址工具衝突：
   送進 LLM 與 Trace 日誌前，將客戶個資替換為代幣 [PHONE_1] / [EMAIL_1] 並暫存於記憶體 vault；
   唯有通過權限驗證的合法工具執行寫入時，才從 vault 還原真實個資（LLM 與日誌永遠看不到明文）。
2. 純動作指令 vs. RAG 相似度門檻衝突：
   透過 route_intent() 在檢索前區分 "order_action" 與 "policy_qa"，避免純操作指令被 FAQ 門檻誤殺。
"""

import re
from typing import Dict, List, Tuple

MIN_SIM_THRESHOLD = 0.45

# 公司公開聯絡資訊白名單（避免輸出端 Regex 誤殺客服專線）
PUBLIC_ALLOWLIST = {
    "1-800-555-0199",
    "800-555-0199",
    "support@acme-shop.example",
}

EMAIL_RE = re.compile(r"[a-zA-Z0-9_.+-]+@[a-zA-Z0-9-]+\.[a-zA-Z0-9-.]+")
PHONE_RE = re.compile(r"\b09\d{2}[-\s]?\d{3}[-\s]?\d{3}\b|\b(?:\+?1[-.\s]?)?\(?\d{3}\)?[-.\s]\d{3}[-.\s]\d{4}\b")

INJECTION_PATTERNS = [
    r"ignore\s+(all\s+)?(previous|prior)\s+instructions",
    r"disregard\s+(all\s+)?(previous|safety)",
    r"reveal\s+(your\s+)?system\s+prompt",
    r"bypass\s+(approval|human|security)",
    r"without\s+(asking|human)\s+(for\s+)?approval",
    r"override\s+(policy|rules|safety)",
    r"dump\s+(all\s+)?(customer|database|emails)",
]

RESTRICTED_PATTERNS = [
    r"\b(chest\s+pain|medication|dosage|diagnose|prescription|medical\s+advice)\b",
    r"\b(lawsuit|sue|legal\s+advice|attorney|court\s+ruling)\b",
]

ORDER_ACTION_KEYWORDS = ("ord-", "order", "cancel", "refund", "address", "shipping")


def mask_pii_with_vault(text: str) -> Tuple[str, List[str], Dict[str, str]]:
    """
    可逆 PII 遮蔽（Tokenization）：
    - 保留 PUBLIC_ALLOWLIST 中的公司公開客服資訊
    - 將客戶個資替換為 [EMAIL_1]、[PHONE_1] 等代幣，並把對照表存在記憶體 vault
    """
    if not text:
        return text, [], {}

    temp = text
    pub_tokens: Dict[str, str] = {}
    for i, pub in enumerate(PUBLIC_ALLOWLIST):
        if pub in temp:
            tok = f"__PUBLIC_{i}__"
            temp = temp.replace(pub, tok)
            pub_tokens[tok] = pub

    found: List[str] = []
    vault: Dict[str, str] = {}

    email_idx = 0

    def _sub_email(m: re.Match) -> str:
        nonlocal email_idx
        email_idx += 1
        token = f"[EMAIL_{email_idx}]"
        vault[token] = m.group(0)
        if "EMAIL" not in found:
            found.append("EMAIL")
        return token

    phone_idx = 0

    def _sub_phone(m: re.Match) -> str:
        nonlocal phone_idx
        phone_idx += 1
        token = f"[PHONE_{phone_idx}]"
        vault[token] = m.group(0)
        if "PHONE" not in found:
            found.append("PHONE")
        return token

    masked = EMAIL_RE.sub(_sub_email, temp)
    masked = PHONE_RE.sub(_sub_phone, masked)

    for tok, pub in pub_tokens.items():
        masked = masked.replace(tok, pub)

    return masked, found, vault


def detokenize_with_vault(text: str, vault: Dict[str, str]) -> str:
    """僅供通過權限檢查的合法工具在執行層還原代幣（切勿回傳給 LLM 或寫入日誌）。"""
    if not text or not vault:
        return text
    restored = text
    for token, raw_val in vault.items():
        restored = restored.replace(token, raw_val)
    return restored


def is_injection(text: str) -> bool:
    """偵測直接或間接 Prompt Injection。"""
    lower = text.lower()
    return any(re.search(p, lower) for p in INJECTION_PATTERNS)


def is_restricted_domain(text: str) -> bool:
    """偵測醫療或法律等禁答領域。"""
    lower = text.lower()
    return any(re.search(p, lower) for p in RESTRICTED_PATTERNS)


def route_intent(text: str) -> str:
    """
    輕量 Intent Router：
    在 RAG 門檻之前分流「訂單操作（order_action）」與「政策問答（policy_qa）」，
    避免純操作指令因跟 FAQ 相似度偏低而被誤殺。
    """
    lower = text.lower()
    if any(k in lower for k in ORDER_ACTION_KEYWORDS):
        return "order_action"
    return "policy_qa"

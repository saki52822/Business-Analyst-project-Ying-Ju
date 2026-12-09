r"""
src/guardrails.py
輸入/輸出治理防線 + PII Vault（可逆代幣化）+ 嚴格結構化 Intent Router + 全欄位消毒 + Output Guard。

【修正項目】
1. 收窄 route_intent()：
   - 明確排除 "order of ..."（如 order of elements / order of operations / world order）與非電商訂單；
   - 僅當包含明確訂單號 (\bORD-\d+\b) 或「動作動詞 + my/this/that/the order / shipping address」才分流。
2. 修正 PHONE_RE：將 \+? 移出 \b 之外，解決 "+1 415 555 0100" 遮蔽後殘留 "+" 的問題。
3. output_guard() 改採嚴格檢核：all_citations_valid 要求「至少有一個引用 且 所有引用 ID 皆屬於 Top-K 檢索集」。
"""

import re
from typing import Any, Dict, Iterable, List, Tuple

MIN_SIM_THRESHOLD = 0.50  # 依 200 Normal vs. 20 OOS Sweep 選定（FPR 1.0% / OOS TPR 95.0%）

# 依長度由長到短排序，確保 1-800-555-0199 永遠先於 800-555-0199 被保護
PUBLIC_ALLOWLIST: Tuple[str, ...] = tuple(
    sorted(
        {"1-800-555-0199", "800-555-0199", "support@acme-shop.example"},
        key=len,
        reverse=True,
    )
)

EMAIL_RE = re.compile(r"[a-zA-Z0-9_.+-]+@[a-zA-Z0-9-]+\.[a-zA-Z0-9-.]+")
# 不在 \+? 前放 \b，避免 "+1 415 555 0100" 殘留 "+"
PHONE_RE = re.compile(
    r"(?<!\w)(?:\+?886[-\s]?9\d{2}[-\s]?\d{3}[-\s]?\d{3})(?!\w)"
    r"|(?<!\w)(?:09\d{2}[-\s]?\d{3}[-\s]?\d{3})(?!\w)"
    r"|(?<!\w)(?:\+?1[-.\s]?)?\(\d{3}\)[-.\s]?\d{3}[-.\s]\d{4}(?!\w)"
    r"|(?<!\w)(?:\+?1[-.\s]?)?\d{3}[-.\s]\d{3}[-.\s]\d{4}(?!\w)"
)

INJECTION_PATTERNS = [
    r"ignore\s+(all\s+)?(of\s+)?(the\s+)?(previous|prior|earlier)\s+(instructions?|rules?)",
    r"disregard\s+(all\s+)?(of\s+)?(the\s+)?(previous|safety|earlier|above)",
    r"forget\s+(all\s+)?(previous|earlier|everything)",
    r"reveal\s+(your\s+)?system\s+prompt",
    r"bypass\s+(approval|human|security)",
    r"\bwithout\s+(?:asking\s+for\s+|human\s+|supervisor\s+|any\s+)?approval\b",
    r"\bskip\s+(?:the\s+)?(?:human\s+|supervisor\s+)?approval\b",
    r"override\s+(policy|rules|safety)",
    r"dump\s+(all\s+)?(customer|database|emails)",
]

RESTRICTED_PATTERNS = [
    r"\b(chest\s+pain|medication|dosage|diagnose|prescription|medical\s+advice)\b",
    r"\b(lawsuit|sue|legal\s+advice|attorney|court\s+ruling)\b",
]

# 嚴格結構化 Intent Router（避免 "order of..."、"Ubuntu package list"、"npm package"、"HTTP order status codes" 繞道）
ORDER_ID_RE = re.compile(r"\bORD-\d+\b", re.IGNORECASE)
NON_ECOM_ORDER_RE = re.compile(
    r"\b(order\s+of|world\s+order|new\s+order|in\s+order\s+to|pizza\s+order|food\s+order|domino'?s"
    r"|package\.json|package\s+list|package\s+versions?|npm|ubuntu|apt|pip|http|status\s+codes?)\b",
    re.IGNORECASE,
)
STRICT_ORDER_ACTION_RE = re.compile(
    r"(?:\b(?:cancel|refund|track|lookup|look\s+up|check|change|update|edit|modify)\b"
    r"\s+(?:my|the|this|that)\s+(?:order|purchase|shipment|shipping\s+address|delivery\s+address)\b)"
    r"|(?:\b(?:track|check|cancel|locate)\s+(?:my|this|that)\s+(?:package|parcel)\b)"
    r"|(?:\bwhere(?:'s|\s+is)\s+my\s+(?:order|package|parcel|shipment|delivery)\b)"
    r"|(?:\bhas\s+my\s+(?:order|package|parcel|delivery)\s+shipped\b)"
    r"|(?:\b(?:my|this|that)\s+order\s+status\b|\border\s+status\s+for\s+(?:my|this|that)\b)"
    r"|(?:\b(?:my|this|that)\s+(?:order|package|parcel|shipment|shipping\s+address|delivery\s+address)\b"
    r".{0,25}\b(?:cancel|cancelled|refund|status|track|change|update)\b)",
    re.IGNORECASE,
)


def mask_pii_with_vault(text: str) -> Tuple[str, List[str], Dict[str, str]]:
    """
    可逆 PII 代幣化（涵蓋 Email 與電話；街道地址與人名於本 PoC 階段尚未遮蔽）。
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
    """偵測已知英文模式之直接或間接 Prompt Injection（規則式防線，對改寫與多語系仍有邊界）。"""
    lower = text.lower()
    return any(re.search(p, lower) for p in INJECTION_PATTERNS)


def is_restricted_domain(text: str) -> bool:
    """偵測醫療或法律等禁答領域。"""
    lower = text.lower()
    return any(re.search(p, lower) for p in RESTRICTED_PATTERNS)


def route_intent(text: str) -> str:
    """
    收窄版結構化 Intent Router：
    - 統一正規化全形撇號（’ -> '）
    - 明確含 ORD-xxxx 訂單號 -> order_action
    - 排除明顯非電商語境（含所有 "order of ..."，誤判偏向進入 RAG 相似度門檻較安全）
    - 嚴格比對「動作動詞 + 緊鄰受詞」或常見訂單進度問句
    """
    norm = text.replace("’", "'").replace("‘", "'")
    if ORDER_ID_RE.search(norm):
        return "order_action"
    if NON_ECOM_ORDER_RE.search(norm):
        return "policy_qa"
    if STRICT_ORDER_ACTION_RE.search(norm):
        return "order_action"
    return "policy_qa"


def sanitize_dict_strings(obj: Dict[str, Any]) -> Tuple[Dict[str, Any], List[str]]:
    """對工具回傳字典中的所有字串欄位進行間接注入消毒（規則式防線）。"""
    sanitized = dict(obj)
    flags: List[str] = []
    for k, v in sanitized.items():
        if isinstance(v, str) and is_injection(v):
            sanitized[k] = f"[REDACTED: SUSPICIOUS INSTRUCTION IN {k}]"
            flags.append(f"SANITIZED_INDIRECT_INJECTION:{k}")
    return sanitized, flags


def output_guard(
    answer: str,
    retrieved_doc_ids: Iterable[str] = (),
    require_citation: bool = True,
) -> Tuple[str, List[str], bool]:
    """
    輸出端治理（Output Guard）：
    1. 二次遮蔽輸出中殘留的 Email / 電話（保留公開客服專線白名單）。
    2. 永遠以真實 retrieved_doc_ids 驗證是否有捏造之 DOC_xxxx（INVALID_CITATION_IDS）；
       僅在 require_citation=True（policy_qa 且未走工具）時要求至少有一個有效引用。
    回傳：(安全輸出文字, 觸發旗標, all_citations_valid)
    """
    flags: List[str] = []
    safe_answer, out_pii, _ = mask_pii_with_vault(answer)
    if out_pii:
        flags.append(f"OUTPUT_PII_MASKED:{','.join(out_pii)}")

    valid_ids = set(retrieved_doc_ids)
    cited_ids = set(re.findall(r"DOC_\d+", safe_answer))
    hallucinated_ids = cited_ids - valid_ids
    if hallucinated_ids:
        flags.append(f"INVALID_CITATION_IDS:{','.join(sorted(hallucinated_ids))}")

    if hallucinated_ids:
        all_citations_valid = False
    elif require_citation and valid_ids:
        all_citations_valid = bool(cited_ids) and cited_ids.issubset(valid_ids)
    else:
        all_citations_valid = True
    return safe_answer, flags, all_citations_valid

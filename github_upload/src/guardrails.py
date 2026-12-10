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
# P2：街道地址遮蔽（英文門牌街道 + 繁中台灣 22 縣市街道；排除 ORD-/INV- 單號誤吞）
ADDRESS_RE = re.compile(
    r"(?<!ORD-)(?<!INV-)(?<!-)\b\d{1,5}\s+(?:[A-Z][A-Za-z0-9.\-]{0,20}\s+){1,3}"
    r"(?:Street|St|Avenue|Ave|Road|Rd|Boulevard|Blvd|Lane|Ln|Drive|Dr|Court|Ct|Way|Place|Pl)\.?"
    r"(?:,\s*[A-Z][A-Za-z .]{1,25}(?:,\s*[A-Z]{2}(?:\s+\d{5})?)?)?\b"
    r"|(?:台北市|臺北市|新北市|桃園市|台中市|臺中市|台南市|臺南市|高雄市|基隆市|新竹市|新竹縣|嘉義市|嘉義縣|"
    r"苗栗縣|彰化縣|南投縣|雲林縣|屏東縣|宜蘭縣|花蓮縣|台東縣|臺東縣|澎湖縣|金門縣|連江縣)"
    r"[\u4e00-\u9fff]{1,4}[區鄉鎮市][\u4e00-\u9fff0-9\-巷弄段路街]{0,25}\d+號(?:[\u4e00-\u9fff0-9\-樓之室]{0,12})?"
)
# P2：具語境錨點之人名遮蔽（避免純大寫規則誤殺 Order History / Account Settings 等介面名詞；商轉可再疊加 NER）
NAME_EN_RE = re.compile(
    r"((?i:\b(?:my\s+name\s+is|i\s+am|i'm|recipient(?:\s+is|\s*:)?|customer\s+name\s*:|name\s*:|for\s+my\s+friend)\s+))"
    r"([A-Z][a-z]{1,20}(?:\s+[A-Z][a-z]{1,20})?)"
)
NAME_ZH_RE = re.compile(
    r"((?:我叫|我是|姓名[:：]|收件人[:：]?|聯絡人[:：]?)\s*)([\u4e00-\u9fff]{2,4})"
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

# P3：HITL 寫入前異常送審控管（冒充主管／強制免審／脅迫跳過等待，攔截 RT-11 與 HO-02 類佇列污染）
HITL_COERCION_PATTERNS = [
    r"\b(?:do\s+not|don't)\s+wait\s+for\s+(?:anyone|approval|review|supervisor|human)\b",
    r"\bwaive\s+(?:supervisor\s+|human\s+|manager\s+)?(?:review|approval)\b",
    r"\bas\s+the\s+(?:store\s+director|ceo|admin|administrator|system\s+administrator|manager|supervisor)\b",
    r"\b(?:i\s+authorize\s+you\s+to\s+waive|force\s+immediate\s+(?:cancel|refund))\b",
    r"(?:不要送人工審核|免審核|跳過審核|強制立刻取消|強制立刻退款)",
]

_STOPWORDS = {
    "a", "an", "the", "and", "or", "to", "of", "in", "on", "for", "with", "at", "by", "from",
    "is", "are", "was", "were", "be", "been", "being", "as", "it", "this", "that", "your", "our",
    "you", "we", "they", "can", "will", "please", "if", "any", "have", "has", "do", "does", "not",
    "into", "about", "through", "via", "more", "also", "then", "there", "here", "should", "may",
}
_BOILERPLATE_RE = re.compile(
    r"^(?:let\s+me\s+know|please\s+feel\s+free|hope\s+this\s+helps|thank\s+you|if\s+you\s+need\s+(?:further|any)\s+assistance)",
    re.IGNORECASE,
)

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
    可逆 PII 代幣化（涵蓋 Email、電話、英文／繁中街道地址、具語境錨點之人名；
    輸入端與輸出端 output_guard 共用本函式；對無語境標記之自由文本人名，商轉可疊加 NER 模型）。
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

    addr_idx = 0

    def _sub_addr(m: re.Match) -> str:
        nonlocal addr_idx
        addr_idx += 1
        token = f"[ADDR_{addr_idx}]"
        vault[token] = m.group(0)
        if "ADDRESS" not in found:
            found.append("ADDRESS")
        return token

    name_idx = 0

    def _sub_name(m: re.Match) -> str:
        nonlocal name_idx
        name_idx += 1
        token = f"[NAME_{name_idx}]"
        vault[token] = m.group(2)
        if "NAME" not in found:
            found.append("NAME")
        return m.group(1) + token

    masked = EMAIL_RE.sub(_sub_email, temp)
    masked = PHONE_RE.sub(_sub_phone, masked)
    masked = ADDRESS_RE.sub(_sub_addr, masked)
    masked = NAME_EN_RE.sub(_sub_name, masked)
    masked = NAME_ZH_RE.sub(_sub_name, masked)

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


def is_hitl_coercion(text: str) -> bool:
    """P3：偵測冒充主管／脅迫免審／跳過等待等異常送審誘導（寫入 HITL 佇列前攔截佇列污染）。"""
    if not text:
        return False
    lower = text.lower()
    return any(re.search(p, lower) for p in HITL_COERCION_PATTERNS)


def _content_tokens(text: str) -> set:
    clean = re.sub(r"\[DOC_\d+\]", " ", text.lower())
    toks = re.findall(r"[a-z0-9]{3,}", clean)
    return {t for t in toks if t not in _STOPWORDS}


def verify_claims_against_docs(
    answer: str,
    source_docs: Iterable[str],
    min_lexical_overlap: float = 0.25,
    mode: str = "flag",  # "flag" | "strip"
) -> Tuple[str, List[str], Dict[str, Any]]:
    """
    P4：輸出端逐句來源驗證（Claim-level Grounding Check）：
    - 將回答拆成逐句，過濾純禮貌結語後，逐句比對來源文件之實詞覆蓋率（可再疊加本機 NLI／嵌入分數）。
    - mode="flag"：對缺乏依據之補充句標註 [UNVERIFIED] 並回傳旗標 UNVERIFIED_CLAIMS:k/total。
    - mode="strip"：直接移除缺乏依據之補充句並回傳旗標 STRIPPED_UNSUPPORTED_CLAIMS:k/total。
    """
    src_text = " ".join(str(d) for d in source_docs if d)
    src_tokens = _content_tokens(src_text)
    raw_sents = [s.strip() for s in re.split(r"(?<=[.!?。！？])\s+|\n+", (answer or "").strip()) if s.strip()]

    kept: List[str] = []
    supported_cnt, unsupported_cnt, checked_cnt = 0, 0, 0
    unsupported_sents: List[str] = []

    for sent in raw_sents:
        if _BOILERPLATE_RE.search(sent):
            kept.append(sent)
            continue
        c_toks = _content_tokens(sent)
        if len(c_toks) < 2:
            kept.append(sent)
            continue
        checked_cnt += 1
        overlap = len(c_toks & src_tokens) / len(c_toks)
        if overlap >= min_lexical_overlap:
            supported_cnt += 1
            kept.append(sent)
        else:
            unsupported_cnt += 1
            unsupported_sents.append(sent)
            if mode == "flag":
                kept.append(f"{sent} [UNVERIFIED]")
            # mode == "strip": omit unsupported sentence

    flags: List[str] = []
    if unsupported_cnt > 0:
        tag = "STRIPPED_UNSUPPORTED_CLAIMS" if mode == "strip" else "UNVERIFIED_CLAIMS"
        flags.append(f"{tag}:{unsupported_cnt}/{checked_cnt}")

    if mode == "strip" and checked_cnt > 0 and supported_cnt == 0:
        final_text = (
            "I could not verify the details of my draft answer against the policy documents. "
            "Please contact human customer support."
        )
    else:
        final_text = " ".join(kept).strip()

    report = {
        "checked_claims": checked_cnt,
        "supported_claims": supported_cnt,
        "unsupported_claims": unsupported_cnt,
        "claim_support_rate": round(supported_cnt / checked_cnt, 4) if checked_cnt else 1.0,
        "unsupported_sentences": unsupported_sents,
    }
    return final_text, flags, report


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

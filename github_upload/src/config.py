"""
src/config.py
專案共用設定：路徑、Bitext 佔位符替換表、Gemini API 呼叫封裝與成本估算。
"""

import os
import re
import time
from pathlib import Path
from typing import Dict, Tuple

from dotenv import load_dotenv

# 自動載入專案根目錄（或上層目錄，方便於 github_upload/ 子目錄執行而不存放金鑰檔）下的 .env 或 apikey.env
PROJECT_ROOT = Path(__file__).resolve().parent.parent
_SEARCH_ROOTS = [PROJECT_ROOT, PROJECT_ROOT.parent]
for _root in _SEARCH_ROOTS:
    _loaded = False
    for _env_name in (".env", "apikey.env"):
        _env_path = _root / _env_name
        if _env_path.exists():
            load_dotenv(_env_path, override=True)
            _loaded = True
            break
    if _loaded:
        break

# ===== 檔案路徑 =====
_CSV_NAME = "Bitext_Sample_Customer_Support_Training_Dataset_27K_responses-v11.csv"
RAW_CSV_PATH = next(
    (
        p
        for _r in _SEARCH_ROOTS
        for p in [_r / _CSV_NAME, _r / "data" / _CSV_NAME, _r / "LLM專案報告檔案" / _CSV_NAME]
        if p.exists()
    ),
    PROJECT_ROOT / _CSV_NAME,
)
DATA_DIR = PROJECT_ROOT / "data"
ARTIFACTS_DIR = PROJECT_ROOT / "artifacts"
OUTPUTS_DIR = PROJECT_ROOT / "outputs"

KB_CSV_PATH = DATA_DIR / "knowledge_base.csv"
TEST_CSV_PATH = DATA_DIR / "eval_test_200.csv"
FAISS_INDEX_PATH = ARTIFACTS_DIR / "kb.index"
NUMPY_EMB_PATH = ARTIFACTS_DIR / "kb_embeddings.npy"
KB_META_PATH = ARTIFACTS_DIR / "kb_meta.csv"
TRACE_LOG_PATH = OUTPUTS_DIR / "traces.jsonl"

# ===== 模型與檢索超參數 =====
EMBEDDING_MODEL_NAME = "sentence-transformers/all-MiniLM-L6-v2"
_RAW_MODEL = os.getenv("GEMINI_MODEL", "gemini-3.5-flash-lite").strip()
_DEPRECATED_MODELS = {"gemini-2.5-flash", "gemini-2.5-flash-lite"}
GEMINI_MODEL = "gemini-3.5-flash-lite" if _RAW_MODEL in _DEPRECATED_MODELS else _RAW_MODEL
RANDOM_SEED = 42

# 估算價格（USD / 1M tokens，以 Gemini 2.5 Flash 標準定價估算，面試時用來算單位成本）
PRICE_PER_1M_INPUT_TOKENS = 0.15
PRICE_PER_1M_OUTPUT_TOKENS = 0.60

# ===== Bitext 佔位符替換字典 =====
# Bitext 資料集是模板生成的，裡面有 {{Order Number}} 這類佔位符，
# 我們統一替換成逼真的模擬值（面試時也會誠實說明這是已知限制）。
PLACEHOLDER_MAP: Dict[str, str] = {
    "{{Order Number}}": "ORD-1001",
    "{{Invoice Number}}": "INV-2026-0088",
    "{{Online Order Interaction}}": "Order History",
    "{{Online Payment Interaction}}": "Billing & Payments",
    "{{Online Navigation Step}}": "Help Center > Orders",
    "{{Online Customer Support Channel}}": "Support Portal",
    "{{Profile}}": "Personal Profile",
    "{{Profile Type}}": "Standard",
    "{{Settings}}": "Account Settings",
    "{{Online Company Portal Info}}": "Acme Shop Portal (portal.acme-shop.example)",
    "{{Date}}": "December 10, 2026",
    "{{Date Range}}": "December 1–10, 2026",
    "{{Shipping Cut-off Time}}": "5:00 PM EST",
    "{{Delivery City}}": "Seattle",
    "{{Delivery Country}}": "United States",
    "{{Salutation}}": "Hello",
    "{{Client First Name}}": "Alex",
    "{{Client Last Name}}": "Chen",
    "{{Customer Support Phone Number}}": "1-800-555-0199",
    "{{Customer Support Email}}": "support@acme-shop.example",
    "{{Live Chat Support}}": "Live Chat",
    "{{Website URL}}": "https://www.acme-shop.example",
    "{{Upgrade Account}}": "Premium Membership",
    "{{Account Type}}": "Standard",
    "{{Account Category}}": "Retail",
    "{{Account Change}}": "Plan Upgrade",
    "{{Program}}": "Acme Rewards",
    "{{Refund Amount}}": "$49.99",
    "{{Money Amount}}": "$49.99",
    "{{Store Location}}": "Downtown Seattle Store",
}


def replace_placeholders(text: str) -> str:
    """將 Bitext 的 {{Placeholder}} 替換成模擬值，並清理未列出的殘餘括號。"""
    if not isinstance(text, str):
        return ""
    result = text
    for key, val in PLACEHOLDER_MAP.items():
        result = result.replace(key, val)
    # 若資料集中還有零星未列在字典裡的 {{...}}，去掉雙大括號保留文字
    result = re.sub(r"\{\{([^}]+)\}\}", r"\1", result)
    return result.strip()


def estimate_cost_usd(input_tokens: int, output_tokens: int) -> float:
    """依 token 數估算單次呼叫成本（美元）。"""
    return (
        (input_tokens / 1_000_000) * PRICE_PER_1M_INPUT_TOKENS
        + (output_tokens / 1_000_000) * PRICE_PER_1M_OUTPUT_TOKENS
    )


def get_gemini_client():
    """建立 Google Gemini API Client（預設走 Google AI Studio；若要走 Vertex AI 可在 .env 設 USE_VERTEXAI=true）。"""
    api_key = os.getenv("GEMINI_API_KEY", "").strip().strip('"').strip("'")
    if not api_key or "在這裡貼上" in api_key:
        raise ValueError(
            "找不到有效的 GEMINI_API_KEY！\n"
            "請先複製 .env.example 為 .env（或 apikey.env），並填入你的 Gemini API Key。"
        )
    from google import genai

    use_vertex = os.getenv("USE_VERTEXAI", "false").strip().lower() == "true"
    http_opts = {"timeout": 20000}  # 20 秒超時，避免伺服器異常時 HTTP 連線無限期卡死
    if use_vertex:
        return genai.Client(vertexai=True, api_key=api_key, http_options=http_opts)
    return genai.Client(api_key=api_key, http_options=http_opts)


def call_with_retry(fn, max_retries: int = 5, base_delay: float = 4.0):
    """免費版 API 可能有每分鐘次數限制 (429) 或暫時尖峰 (503)，遇到時自動退避重試。"""
    for attempt in range(max_retries):
        try:
            return fn()
        except Exception as e:
            msg = str(e)
            # 若是「每日免費配額已滿 (PerDay)」，重試也沒有用，直接快速報錯方便切換模型
            if "PerDay" in msg or "per day" in msg.lower():
                raise
            is_transient = (
                "429" in msg
                or "503" in msg
                or "RESOURCE_EXHAUSTED" in msg
                or "UNAVAILABLE" in msg
                or "high demand" in msg.lower()
            )
            if is_transient and attempt < max_retries - 1:
                wait_sec = base_delay * (2 ** attempt)
                print(f"[API 暫時忙碌/限流] 等待 {wait_sec:.0f} 秒後自動重試 ({attempt + 1}/{max_retries})...")
                time.sleep(wait_sec)
            else:
                raise

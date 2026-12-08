"""
Заглушка DLP-логики для первого спринта.
Три вердикта: allow / mask / block на синтетических правилах.
"""

from __future__ import annotations

import re
import uuid
from pathlib import Path
from typing import Any

import yaml

# Путь к чёрному списку относительно корня проекта
BLACKLIST_PATH = Path(__file__).resolve().parents[2] / "config" / "blacklist.yaml"


def _load_blacklist() -> list[dict[str, str]]:
    """Загружает чёрный список из YAML."""
    if not BLACKLIST_PATH.exists():
        return []
    with open(BLACKLIST_PATH, encoding="utf-8") as f:
        data = yaml.safe_load(f) or {}
    return data.get("blacklisted_counterparties", [])


def _normalize(text: str) -> str:
    """Приводит текст к виду, удобному для сравнения."""
    return " ".join(text.lower().split())


def _make_placeholder(entity_type: str, index: int) -> str:
    """Создаёт плейсхолдер формата {{DLP_TYPE_001_XXXX}}."""
    random_part = uuid.uuid4().hex[:4].upper()
    return f"{{{{DLP_{entity_type.upper()}_{index:03d}_{random_part}}}}}"


def decide_verdict(text: str) -> dict[str, Any]:
    """
    Главная функция-заглушка.

    Возвращает словарь, который потом можно почти без изменений
    подставить в ответ API (status=done + эти поля).
    """
    normalized = _normalize(text)
    blacklist = _load_blacklist()

    # 1. Сначала проверяем чёрный список → block
    for item in blacklist:
        name = item.get("normalized_name", "")
        if name and name in normalized:
            return {
                "verdict": "block",
                "masked_text": None,
                "placeholder_map": {},
                "incident": {
                    "detected": True,
                    "entity_counts": {"organization": 1},
                    "policy_ids": [item.get("policy_id", "COUNTERPARTY_BLACKLIST")],
                    "blocked_entity_types": ["organization"],
                },
                "block_reason_code": "BLACKLISTED_COUNTERPARTY",
            }

    # 2. Ищем email простым регулярным выражением → mask
    email_pattern = re.compile(r"[a-zA-Z0-9._%+-]+@[a-zA-Z0-9.-]+\.[a-zA-Z]{2,}")
    emails = email_pattern.findall(text)

    if emails:
        masked_text = text
        placeholder_map: dict[str, dict[str, str]] = {}
        entity_counts: dict[str, int] = {}

        for i, email in enumerate(emails, start=1):
            placeholder = _make_placeholder("email", i)
            masked_text = masked_text.replace(email, placeholder, 1)
            placeholder_map[placeholder] = {
                "type": "email",
                "original_value": email,
            }
            entity_counts["email"] = entity_counts.get("email", 0) + 1

        return {
            "verdict": "mask",
            "masked_text": masked_text,
            "placeholder_map": placeholder_map,
            "incident": {
                "detected": True,
                "entity_counts": entity_counts,
                "policy_ids": ["PII_MASK"],
                "blocked_entity_types": [],
            },
            "block_reason_code": None,
        }

    # 3. Всё чисто → allow
    return {
        "verdict": "allow",
        "masked_text": text,
        "placeholder_map": {},
        "incident": {
            "detected": False,
            "entity_counts": {},
            "policy_ids": [],
            "blocked_entity_types": [],
        },
        "block_reason_code": None,
    }
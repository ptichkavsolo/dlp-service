"""
Заглушка DLP-логики для первого спринта.
Адаптирована под K2 Interop 1.0.0 (работа с fragments).
"""

from __future__ import annotations

import re
import uuid
from pathlib import Path
from typing import Any

import yaml

# Путь к чёрному списку
BLACKLIST_PATH = Path(__file__).resolve().parents[2] / "config" / "blacklist.yaml"


def _load_blacklist() -> list[dict[str, str]]:
    if not BLACKLIST_PATH.exists():
        return []
    with open(BLACKLIST_PATH, encoding="utf-8") as f:
        data = yaml.safe_load(f) or {}
    return data.get("blacklisted_counterparties", [])


def _normalize(text: str) -> str:
    return " ".join(text.lower().split())


def _make_placeholder(entity_type: str, index: int) -> str:
    """Пока оставляем старый формат меток (окончательный ещё не утверждён)."""
    random_part = uuid.uuid4().hex[:4].upper()
    return f"{{{{DLP_{entity_type.upper()}_{index:03d}_{random_part}}}}}"


def decide_verdict(fragments: list[dict[str, str]]) -> dict[str, Any]:
    """
    Главная функция-заглушка под K2 Interop 1.0.0.

    Принимает:
        fragments = [{"id": "f1", "text": "..."}, {"id": "f2", "text": "..."}]

    Возвращает словарь с полями:
        - verdict: "allow" | "mask" | "block"
        - fragments: список фрагментов (при block — пустой список)
        - incident: {"detected": bool, "entity_counts": {...}}
    """
    if not fragments:
        # Пустой список фрагментов считаем ошибкой входных данных,
        # но для заглушки просто возвращаем allow.
        return {
            "verdict": "allow",
            "fragments": [],
            "incident": {
                "detected": False,
                "entity_counts": {},
            },
        }

    blacklist = _load_blacklist()
    email_pattern = re.compile(r"[a-zA-Z0-9._%+-]+@[a-zA-Z0-9.-]+\.[a-zA-Z]{2,}")

    # ---------- 1. Проверяем чёрный список по всем фрагментам ----------
    for frag in fragments:
        text = frag.get("text", "")
        normalized = _normalize(text)
        for item in blacklist:
            name = item.get("normalized_name", "")
            if name and name in normalized:
                return {
                    "verdict": "block",
                    "fragments": [],  # по новому контракту при block — пустой список
                    "incident": {
                        "detected": True,
                        "entity_counts": {"organization": 1},
                    },
                }

    # ---------- 2. Ищем email во всех фрагментах ----------
    new_fragments: list[dict[str, str]] = []
    entity_counts: dict[str, int] = {}
    email_index = 0
    found_email = False

    for frag in fragments:
        original_text = frag.get("text", "")
        frag_id = frag.get("id", "")
        masked_text = original_text

        emails = email_pattern.findall(original_text)
        for email in emails:
            email_index += 1
            placeholder = _make_placeholder("email", email_index)
            masked_text = masked_text.replace(email, placeholder, 1)
            entity_counts["email"] = entity_counts.get("email", 0) + 1
            found_email = True

        new_fragments.append({
            "id": frag_id,
            "text": masked_text,
        })

    if found_email:
        return {
            "verdict": "mask",
            "fragments": new_fragments,
            "incident": {
                "detected": True,
                "entity_counts": entity_counts,
            },
        }

    # ---------- 3. Ничего не нашли → allow ----------
    return {
        "verdict": "allow",
        "fragments": [
            {"id": frag.get("id", ""), "text": frag.get("text", "")}
            for frag in fragments
        ],
        "incident": {
            "detected": False,
            "entity_counts": {},
        },
    }
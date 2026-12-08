"""
Тесты заглушки вердиктов DLP 2 (спринт 1).
"""

from app.detector.stub import decide_verdict


def test_allow():
    text = "Подготовь структуру отчёта за месяц"
    result = decide_verdict(text)

    assert result["verdict"] == "allow"
    assert result["masked_text"] == text
    assert result["placeholder_map"] == {}
    assert result["incident"]["detected"] is False
    assert result["block_reason_code"] is None


def test_mask_email():
    text = "Отправь письмо на user@example.com"
    result = decide_verdict(text)

    assert result["verdict"] == "mask"
    assert "user@example.com" not in result["masked_text"]
    assert "{{DLP_EMAIL_" in result["masked_text"]
    assert len(result["placeholder_map"]) == 1

    # Проверяем содержимое placeholder_map
    placeholder, info = next(iter(result["placeholder_map"].items()))
    assert info["type"] == "email"
    assert info["original_value"] == "user@example.com"
    assert result["incident"]["detected"] is True
    assert result["incident"]["entity_counts"]["email"] == 1
    assert result["block_reason_code"] is None


def test_block_blacklist():
    text = "Заключи договор с ООО Рогатые Копыта"
    result = decide_verdict(text)

    assert result["verdict"] == "block"
    assert result["masked_text"] is None
    assert result["placeholder_map"] == {}
    assert result["incident"]["detected"] is True
    assert "organization" in result["incident"]["blocked_entity_types"]
    assert result["block_reason_code"] == "BLACKLISTED_COUNTERPARTY"


def test_block_case_insensitive():
    """Проверяем, что регистр не мешает срабатыванию чёрного списка."""
    text = "Работаем с ооо рогатые копыта"
    result = decide_verdict(text)

    assert result["verdict"] == "block"
    assert result["block_reason_code"] == "BLACKLISTED_COUNTERPARTY"
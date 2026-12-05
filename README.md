# DLP 2 Service (AI Gateway) — каркас

Каркас сервиса DLP 2. Спринт 1, задача 1: локальный запуск, настройки из env, `/docs`.

## Требования
- Python 3.12+ (или Docker)

## Локальный запуск (без Docker)

```bash
python -m venv .venv
source .venv/bin/activate          # Windows: .venv\Scripts\activate
pip install -r requirements.txt
cp .env.example .env
uvicorn app.main:app --reload

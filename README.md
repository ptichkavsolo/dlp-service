# DLP 2 Service (AI Gateway) — каркас

Каркас сервиса DLP 2. Спринт 1, задача 1: локальный запуск, настройки из env, `/docs`.

## Требования
- Python 3.12+ (или Docker)

## Как запустить локально (windows)

1. Откройте терминал в папке проекта.
2. Создайте и активируйте виртуальное окружение:
   ```powershell
   python -m venv .venv
   .venv\Scripts\Activate.ps1

3. Установите зависимости

pip install -r requirements.txt

4. Создайте файл настроек

Copy-Item .env.example .env

5. Запустите сервис

uvicorn app.main:app --reload

6. Откройте в браузере

Откройте в браузере:

Документация (Swagger): http://127.0.0.1:8000/docs

Проверка статуса: http://127.0.0.1:8000/health

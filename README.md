# РГР: Аудит захищеності вебзастосунку OWASP Vulnerable Flask App (Варіант № 10)

Наскрізний аудит захищеності навчального застосунку **OWASP Vulnerable Flask App** (`Python 3.12`, `Flask`, `SQLite`, джерело: `https://github.com/videvelopers/Vulnerable-Flask-App`) у межах дисципліни «Безпека програмного забезпечення».

- **Виконав:** Євстаф'єв Даніїл Євгенович, група ІП-35
- **Профіль аудиту:** ін’єкції та XSS
- **Ізольований стенд:** `http://127.0.0.1:18080` (Docker Compose, мережа `rgr-isolated`, без публікації на зовнішні інтерфейси)

## Підтверджені та усунуті вразливості

| ID | Вразливість | CWE / OWASP | Маршрут | CVSS 3.1 | Статус |
|----|-------------|-------------|---------|----------|--------|
| V1 | SQL-ін’єкція в пошуку користувача | CWE-89 / A03:2021 | `/user/<name>` | 7.5 | Усунуто + тест |
| V2 | Відображений XSS / HTML-ін’єкція | CWE-79 / A03:2021 | `/welcome2/<name>` | 6.1 | Усунуто + тест |
| V3 | Серверна ін’єкція шаблонів (SSTI) та XSS | CWE-1336 / A03:2021 | `/hello` | 10.0 | Усунуто + тест |
| V4 | Ін’єкція команд ОС (`dig`) | CWE-78 / A03:2021 | `/get_users` | 10.0 | Усунуто + тест |
| V5 | Ін’єкція команд ОС (`/bin/bash`) | CWE-78 / A03:2021 | `/run_file` | 10.0 | Усунуто + тест |
| V6 | Ін’єкція в журнал подій | CWE-117 / A09:2021 | `/logs` | 5.3 | Усунуто + тест |

## Структура репозиторію

- `app/` - вихідний код застосунку (`vulnerable-flask-app-linux.py`, `test.db`, `requirements.txt`, `Dockerfile`)
- `docker-compose.yml` - ізольований стенд (`127.0.0.1:18080:8081`)
- `threat_model/` - розрахунок CVSS v3.1 (`cvss.py`, `scoring.py`, `cvss_scores.json`) та генератор діаграм DFD / дерева атак (`render_diagrams.py`)
- `scans/` - результати сканувань `before/` і `after/` (`Bandit`, `Semgrep`, `pip-audit`, `CycloneDX SBOM`, `Gitleaks`, `pytest`), повний тріаж `before/triage.csv` (31 знахідка: 28 TP / 3 FP) та власні правила Semgrep (`rules/custom_injections_xss.yml`)
- `poc/` - скрипт ручної перевірки (`verify_vulns.py`) та зафіксовані HTTP-докази (`evidence_before.txt`)
- `tests/` - 6 регресійних тестів безпеки та 3 функціональні тести (`test_regression.py`)
- `report/` - фінальний звіт за ДСТУ 3008:2015 (`RGR_Variant10_Yevstafiev_IP35.pdf`, `.docx`) та ілюстрації
- `.github/workflows/security.yml` - автоматизовані перевірки SAST/SCA у CI

## Швидкий запуск і перевірка

```bash
# 1. Запуск ізольованого стенда (доступний лише на 127.0.0.1:18080)
docker compose up --build -d

# 2. Регресійні та функціональні тести (9 тестів)
.venv/bin/pytest -v tests/test_regression.py

# 3. Статичний та композиційний аналіз (SAST / SCA)
.venv/bin/bandit -r app
.venv/bin/semgrep scan --config p/python --config scans/rules/custom_injections_xss.yml app/
.venv/bin/pip-audit -r app/requirements.txt

# 4. Зупинка та очищення стенда
docker compose down -v
```

## Зведення результатів «до / після»

- **pytest:** `6 failed, 3 passed` -> `9 passed`
- **Semgrep (p/python + власні правила):** `22` -> `8` знахідок
- **Semgrep (власні правила):** `5` -> `0` знахідок

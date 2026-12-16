import json
from pathlib import Path
from cvss import base_score

THREATS = [
    ("T-01", "P2 (/user/<name>)", "T/I", "SQL-ін'єкція в пошуку користувача (CWE-89)", "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N"),
    ("T-02", "P2 (/welcome2/<name>)", "T", "Відображений XSS / HTML-ін'єкція (CWE-79)", "CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:C/C:L/I:L/A:N"),
    ("T-03", "P2 (/hello)", "T/E", "SSTI та XSS через render_template_string (CWE-1336 / CWE-79)", "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:H/A:H"),
    ("T-04", "P3 (/get_users)", "T/E", "Ін'єкція команд ОС через dig з shell=True (CWE-78)", "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:H/A:H"),
    ("T-05", "P3 (/run_file)", "T/E", "Ін'єкція команд ОС через /bin/bash з shell=True (CWE-78)", "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:H/A:H"),
    ("T-06", "P4 (/logs)", "T/R", "Ін'єкція у журнал подій restapi.log (CWE-117)", "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:L/A:N"),
    ("T-07", "P4 (/read_file)", "I", "Довільне читання файлів / обхід каталогів (CWE-22)", "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N"),
    ("T-08", "P4 (/create_file)", "T", "Довільний запис файлів на сервері (CWE-22 / CWE-73)", "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:H/A:L"),
    ("T-09", "P5 (/deserialization/)", "T/E", "Небезпечна десеріалізація pickle через сокет 8001 (CWE-502)", "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:H/A:H"),
    ("T-10", "P1 (/login)", "S/E", "Слабка автентифікація з підрядком 'test' (CWE-287)", "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:N"),
    ("T-11", "P4 (/get_log/, /get_admin_mail/)", "I", "Розкриття службових журналів та пошти (CWE-200)", "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:N/A:N"),
    ("T-12", "P4 (/upload)", "T", "Необмежене завантаження файлів без перевірки типу (CWE-434)", "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:H/A:L"),
    ("T-13", "Потік P1->E1 (/route)", "T", "Ін'єкція HTTP-заголовка Content-Type (CWE-113)", "CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:U/C:N/I:L/A:N"),
    ("T-14", "P2 (/user_pass_control)", "D", "ReDoS через неекранований regex re.search (CWE-1333)", "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:H"),
    ("T-15", "P2 (/factorial/<n>)", "D", "Вичерпання ресурсів / переповнення стека (CWE-400)", "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:H"),
]

results = []
for tid, elem, cat, title, vec in THREATS:
    score = base_score(vec)
    results.append({
        "id": tid,
        "elem": elem,
        "cat": cat,
        "title": title,
        "vector": vec,
        "score": score,
    })

out_path = Path(__file__).parent / "cvss_scores.json"
out_path.write_text(json.dumps(results, ensure_ascii=False, indent=2), encoding="utf-8")
print(f"Computed {len(results)} CVSS scores -> {out_path}")
for r in results:
    print(f"{r['id']}  {r['score']:4.1f}  {r['cat']:4s}  {r['title']}")

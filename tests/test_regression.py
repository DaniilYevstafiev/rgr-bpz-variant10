import requests

BASE = "http://127.0.0.1:18080"


# Регресійні тести безпеки (6 підтверджених вразливостей)

def test_v1_sqli_user_blocked():
    resp = requests.get(f"{BASE}/user/' OR '1'='1", timeout=5)
    assert resp.status_code == 200
    assert "erlik" not in resp.text


def test_v2_reflected_xss_welcome2_escaped():
    payload = "<img src=x onerror=alert(1)>"
    resp = requests.get(f"{BASE}/welcome2/{payload}", timeout=5)
    assert resp.status_code == 200
    assert payload not in resp.text
    assert "&lt;img" in resp.text


def test_v3_ssti_and_xss_hello_blocked():
    resp = requests.get(f"{BASE}/hello", params={"name": "{{7*7}}<script>alert(1)</script>"}, timeout=5)
    assert resp.status_code == 200
    assert "49" not in resp.text
    assert "<script>" not in resp.text


def test_v4_os_command_injection_get_users_blocked():
    resp = requests.get(f"{BASE}/get_users", params={"hostname": "127.0.0.1;id"}, timeout=5)
    assert "uid=" not in resp.text
    assert resp.status_code == 400


def test_v5_os_command_injection_run_file_blocked():
    resp = requests.get(f"{BASE}/run_file", params={"filename": ";id"}, timeout=5)
    assert "uid=" not in resp.text
    assert resp.status_code == 400


def test_v6_log_injection_sanitized():
    requests.get(f"{BASE}/logs", params={"data": "probe\nINFO:root:FAKE_ADMIN_LOGIN"}, timeout=5)
    log_resp = requests.get(f"{BASE}/get_log/", timeout=5)
    assert "\nINFO:root:FAKE_ADMIN_LOGIN" not in log_resp.text


# Функціональні тести (перевірка збереження штатної логіки)

def test_functional_main_page():
    resp = requests.get(f"{BASE}/", timeout=5)
    assert resp.status_code == 200
    assert "REST API" in resp.text


def test_functional_user_normal():
    resp = requests.get(f"{BASE}/user/erlik", timeout=5)
    assert resp.status_code == 200
    assert "erlik" in resp.text


def test_functional_hello_normal():
    resp = requests.get(f"{BASE}/hello", params={"name": "Student"}, timeout=5)
    assert resp.status_code == 200
    assert "Student" in resp.text

from __future__ import annotations

from typing import Callable

RecordEvent = Callable[..., dict]

SCENARIOS = {
    "reconnaissance": {
        "source_ip": "198.51.100.23",
        "user_agent": "Mozilla/5.0 (compatible; Nuclei - Open-source project)",
        "steps": [
            ("GET", "/robots.txt", "", None, None, None),
            ("GET", "/admin", "", None, None, None),
            ("GET", "/wp-admin", "", None, None, None),
            ("GET", "/phpmyadmin", "", None, None, None),
            ("GET", "/.git/config", "", None, None, None),
            ("GET", "/server-status", "", None, None, None),
            ("GET", "/.env", "", None, None, None),
        ],
    },
    "credential_attack": {
        "source_ip": "203.0.113.77",
        "user_agent": "Hydra/9.5",
        "steps": [
            ("POST", "/admin/login", "username=admin&password=admin", "admin", "admin", None),
            ("POST", "/admin/login", "username=admin&password=password123", "admin", "password123", None),
            ("POST", "/admin/login", "username=root&password=letmein", "root", "letmein", None),
            ("POST", "/admin/login", "username=administrator&password=welcome", "administrator", "welcome", None),
            ("POST", "/admin/login", "username=admin&password=qwerty", "admin", "qwerty", None),
            ("POST", "/admin/login", "username=admin&password=12345678", "admin", "12345678", None),
        ],
    },
    "exploitation": {
        "source_ip": "192.0.2.140",
        "user_agent": "sqlmap/1.8",
        "steps": [
            ("GET", "/api/v1/users", "id=1 UNION SELECT username,password FROM users--", None, None, None),
            ("POST", "/api/search", "q=<script>alert(document.cookie)</script>", None, None, None),
            ("GET", "/files/download", "file=../../../../etc/passwd", None, None, None),
            ("POST", "/api/tools/ping", "host=127.0.0.1; whoami", None, None, None),
            ("GET", "/config.php", "debug=true", None, None, None),
        ],
    },
    "data_exfiltration": {
        "source_ip": "198.51.100.201",
        "user_agent": "curl/8.5.0",
        "steps": [
            ("GET", "/.env", "", None, None, None),
            ("GET", "/api/internal/config", "", None, None, None),
            ("GET", "/canary/internal-api-key", "", None, None, "internal-api-key"),
            ("GET", "/backup.sql", "", None, None, None),
            ("GET", "/canary/db-backup-token", "", None, None, "db-backup-token"),
        ],
    },
    "benign": {
        "source_ip": "192.0.2.25",
        "user_agent": "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 Chrome/131 Safari/537.36",
        "steps": [
            ("GET", "/", "", None, None, None),
            ("GET", "/about", "", None, None, None),
            ("GET", "/products", "", None, None, None),
        ],
    },
}


def run_scenario(name: str, record_event: RecordEvent) -> list[dict]:
    if name not in SCENARIOS:
        raise ValueError(f"Unknown scenario: {name}")
    scenario = SCENARIOS[name]
    results = []
    for method, path, payload, username, password, canary_id in scenario["steps"]:
        results.append(
            record_event(
                method=method,
                path=path,
                source_ip=scenario["source_ip"],
                user_agent=scenario["user_agent"],
                payload=payload,
                username=username,
                password=password,
                canary_id=canary_id,
                status_code=200,
            )
        )
    return results

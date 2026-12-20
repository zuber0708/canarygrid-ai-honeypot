from __future__ import annotations

import math
import re
from collections import Counter
from dataclasses import dataclass

import numpy as np
from sklearn.ensemble import RandomForestClassifier
from sklearn.metrics import accuracy_score, classification_report, confusion_matrix, f1_score
from sklearn.model_selection import train_test_split

INTENTS = [
    "benign",
    "reconnaissance",
    "credential_attack",
    "exploitation",
    "data_exfiltration",
]

MITRE = {
    "benign": ("—", "No adversary technique inferred"),
    "reconnaissance": ("T1595", "Active Scanning"),
    "credential_attack": ("T1110", "Brute Force"),
    "exploitation": ("T1190", "Exploit Public-Facing Application"),
    "data_exfiltration": ("T1041", "Exfiltration Over C2 Channel"),
}

FEATURE_NAMES = [
    "path_sensitivity",
    "is_post",
    "payload_length_norm",
    "payload_entropy",
    "sql_pattern",
    "xss_pattern",
    "traversal_pattern",
    "command_pattern",
    "bot_user_agent",
    "scanner_user_agent",
    "login_attempt",
    "canary_trigger",
    "session_events",
    "unique_paths",
    "session_login_attempts",
    "session_sensitive_hits",
    "rapid_requests",
    "common_password",
]

SENSITIVE_PATHS = {
    "/.env": 1.0,
    "/backup.sql": 1.0,
    "/api/internal/config": 0.95,
    "/api/v1/users": 0.8,
    "/admin/login": 0.75,
    "/wp-admin": 0.7,
    "/phpmyadmin": 0.8,
    "/server-status": 0.65,
    "/.git/config": 1.0,
    "/config.php": 0.9,
}

SQL_RE = re.compile(r"(\bunion\b.+\bselect\b|\bor\b\s+1\s*=\s*1|'\s*or\s*'|;\s*drop\s+table|--\s*$)", re.I)
XSS_RE = re.compile(r"(<script|javascript:|onerror\s*=|onload\s*=|<svg|<iframe)", re.I)
TRAVERSAL_RE = re.compile(r"(\.\./|\.\.\\|/etc/passwd|boot\.ini|win\.ini)", re.I)
COMMAND_RE = re.compile(r"(;\s*(cat|whoami|id|uname|curl|wget|bash|sh)\b|\|\s*(cat|whoami|id)|\$\(|`[^`]+`)", re.I)
BOT_RE = re.compile(r"(bot|crawler|spider|curl|wget|python-requests|go-http-client)", re.I)
SCANNER_RE = re.compile(r"(nmap|nikto|sqlmap|nuclei|masscan|zgrab|dirbuster|gobuster|hydra|metasploit)", re.I)
COMMON_PASSWORDS = {
    "123456", "password", "admin", "letmein", "qwerty", "12345678",
    "111111", "abc123", "password123", "admin123", "welcome", "monkey",
}


@dataclass
class Prediction:
    intent: str
    confidence: float
    risk_score: int
    mitre_id: str
    mitre_name: str
    explanation: list[str]
    probabilities: dict[str, float]


def shannon_entropy(value: str) -> float:
    if not value:
        return 0.0
    counts = Counter(value)
    length = len(value)
    return -sum((count / length) * math.log2(count / length) for count in counts.values())


def payload_flags(payload: str) -> dict[str, bool]:
    return {
        "sql": bool(SQL_RE.search(payload)),
        "xss": bool(XSS_RE.search(payload)),
        "traversal": bool(TRAVERSAL_RE.search(payload)),
        "command": bool(COMMAND_RE.search(payload)),
    }


def path_sensitivity(path: str) -> float:
    if path in SENSITIVE_PATHS:
        return SENSITIVE_PATHS[path]
    if path.startswith("/canary/"):
        return 1.0
    if any(token in path.lower() for token in ("admin", "config", "backup", "private", "internal", ".env", ".git")):
        return 0.85
    if path.startswith("/api/"):
        return 0.45
    return 0.1


def build_features(
    *,
    method: str,
    path: str,
    user_agent: str,
    payload: str,
    login_attempt: bool,
    canary_trigger: bool,
    common_password: bool,
    session_events: int,
    unique_paths: int,
    session_login_attempts: int,
    session_sensitive_hits: int,
    rapid_requests: bool,
) -> tuple[np.ndarray, dict[str, bool]]:
    flags = payload_flags(payload)
    values = [
        path_sensitivity(path),
        1.0 if method.upper() == "POST" else 0.0,
        min(len(payload) / 300.0, 1.0),
        min(shannon_entropy(payload) / 6.0, 1.0),
        float(flags["sql"]),
        float(flags["xss"]),
        float(flags["traversal"]),
        float(flags["command"]),
        float(bool(BOT_RE.search(user_agent))),
        float(bool(SCANNER_RE.search(user_agent))),
        float(login_attempt),
        float(canary_trigger),
        min(session_events / 15.0, 1.0),
        min(unique_paths / 12.0, 1.0),
        min(session_login_attempts / 10.0, 1.0),
        min(session_sensitive_hits / 10.0, 1.0),
        float(rapid_requests),
        float(common_password),
    ]
    return np.array(values, dtype=float), flags


def _synthetic_dataset(samples_per_class: int = 900, seed: int = 42) -> tuple[np.ndarray, np.ndarray]:
    rng = np.random.default_rng(seed)
    rows: list[list[float]] = []
    labels: list[str] = []

    def bernoulli(p: float) -> float:
        return float(rng.random() < p)

    profiles = {
        # sensitivity, post, payload, entropy, sql, xss, traversal, command, bot, scanner,
        # login, canary, events, unique, logins, sensitive, rapid, common password
        "benign": ([0.05, 0.25], 0.25, [0.0, 0.12], [0.1, 0.45], 0.01, 0.01, 0.005, 0.005, 0.08, 0.005, 0.08, 0.0, [0.0, 0.25], [0.0, 0.2], [0.0, 0.1], [0.0, 0.1], 0.05, 0.03),
        "reconnaissance": ([0.55, 1.0], 0.08, [0.0, 0.08], [0.05, 0.35], 0.03, 0.02, 0.12, 0.03, 0.72, 0.58, 0.04, 0.03, [0.05, 1.0], [0.1, 1.0], [0.0, 0.12], [0.1, 1.0], 0.72, 0.01),
        "credential_attack": ([0.65, 0.9], 0.96, [0.02, 0.16], [0.2, 0.55], 0.08, 0.01, 0.01, 0.01, 0.62, 0.38, 1.0, 0.01, [0.0, 1.0], [0.0, 0.2], [0.0, 1.0], [0.0, 0.65], 0.86, 0.68),
        "exploitation": ([0.35, 1.0], 0.72, [0.04, 0.75], [0.35, 0.95], 0.48, 0.38, 0.42, 0.42, 0.55, 0.45, 0.12, 0.06, [0.0, 0.8], [0.0, 0.7], [0.0, 0.25], [0.0, 0.85], 0.48, 0.04),
        "data_exfiltration": ([0.8, 1.0], 0.35, [0.02, 0.65], [0.2, 0.9], 0.12, 0.02, 0.18, 0.08, 0.48, 0.25, 0.08, 0.72, [0.0, 0.9], [0.0, 0.7], [0.0, 0.2], [0.1, 1.0], 0.42, 0.02),
    }

    for intent in INTENTS:
        profile = profiles[intent]
        for _ in range(samples_per_class):
            row: list[float] = []
            for item in profile:
                if isinstance(item, list):
                    row.append(float(rng.uniform(item[0], item[1])))
                else:
                    row.append(bernoulli(float(item)))
            # Add realistic overlap/noise so the model does not learn a trivial rule table.
            row = [float(np.clip(value + rng.normal(0, 0.035), 0, 1)) for value in row]
            rows.append(row)
            labels.append(intent)
    return np.array(rows), np.array(labels)


class IntentClassifier:
    def __init__(self) -> None:
        X, y = _synthetic_dataset()
        X_train, X_test, y_train, y_test = train_test_split(
            X, y, test_size=0.22, random_state=42, stratify=y
        )
        self.model = RandomForestClassifier(
            n_estimators=280,
            max_depth=14,
            min_samples_leaf=2,
            class_weight="balanced_subsample",
            random_state=42,
            n_jobs=-1,
        )
        self.model.fit(X_train, y_train)
        predictions = self.model.predict(X_test)
        self.metrics = {
            "dataset": "Deterministic synthetic honeypot-session dataset",
            "samples": int(len(X)),
            "features": FEATURE_NAMES,
            "accuracy": round(float(accuracy_score(y_test, predictions)), 4),
            "macro_f1": round(float(f1_score(y_test, predictions, average="macro")), 4),
            "labels": INTENTS,
            "confusion_matrix": confusion_matrix(y_test, predictions, labels=INTENTS).tolist(),
            "classification_report": classification_report(
                y_test, predictions, labels=INTENTS, output_dict=True, zero_division=0
            ),
            "feature_importance": {
                name: round(float(value), 4)
                for name, value in sorted(
                    zip(FEATURE_NAMES, self.model.feature_importances_),
                    key=lambda item: item[1],
                    reverse=True,
                )
            },
            "limitation": "Synthetic-data performance demonstrates the pipeline; it is not a claim of production detection accuracy.",
        }

    def predict(self, features: np.ndarray, *, path: str, flags: dict[str, bool], canary_trigger: bool) -> Prediction:
        probabilities_array = self.model.predict_proba(features.reshape(1, -1))[0]
        probabilities = {
            str(label): round(float(probability), 4)
            for label, probability in zip(self.model.classes_, probabilities_array)
        }
        intent = max(probabilities, key=probabilities.get)
        confidence = probabilities[intent]

        # A triggered canary is a high-fidelity deception signal. Keep the model
        # probabilities visible, but do not let a benign-looking request hide it.
        if canary_trigger and intent in {"benign", "reconnaissance"}:
            intent = "data_exfiltration"
            confidence = max(confidence, 0.88)

        base = {
            "benign": 5,
            "reconnaissance": 42,
            "credential_attack": 72,
            "exploitation": 88,
            "data_exfiltration": 96,
        }[intent]
        risk = int(round(base * (0.55 + 0.45 * confidence) + path_sensitivity(path) * 8))
        if canary_trigger:
            risk = max(risk, 94)
        risk = max(0, min(100, risk))

        explanation: list[str] = []
        if canary_trigger:
            explanation.append("A planted canary token was accessed")
        if path_sensitivity(path) >= 0.75:
            explanation.append("The request targeted a sensitive decoy resource")
        for name, enabled in flags.items():
            if enabled:
                explanation.append(f"Payload contains a {name} attack pattern")
        if features[9] > 0.5:
            explanation.append("User-Agent resembles a known security scanner")
        if features[14] > 0.35:
            explanation.append("Session contains repeated login attempts")
        if features[12] > 0.45 and features[13] > 0.35:
            explanation.append("Session is rapidly probing many distinct paths")
        if not explanation:
            explanation.append("Behaviour is closest to the model's benign session profile")

        mitre_id, mitre_name = MITRE[intent]
        return Prediction(
            intent=intent,
            confidence=round(float(confidence), 4),
            risk_score=risk,
            mitre_id=mitre_id,
            mitre_name=mitre_name,
            explanation=explanation,
            probabilities=probabilities,
        )


_CLASSIFIER: IntentClassifier | None = None


def get_classifier() -> IntentClassifier:
    global _CLASSIFIER
    if _CLASSIFIER is None:
        _CLASSIFIER = IntentClassifier()
    return _CLASSIFIER

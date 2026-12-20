import os
import tempfile
import unittest

os.environ["CANARYGRID_DB"] = os.path.join(tempfile.mkdtemp(), "test.db")

from fastapi.testclient import TestClient

from app.features import build_features, get_classifier
from app.main import app, record_event
from app.storage import clear_events, list_events, stats


class CanaryGridTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.client = TestClient(app)

    def setUp(self):
        clear_events()

    def test_model_metrics_are_reported(self):
        metrics = get_classifier().metrics
        self.assertGreaterEqual(metrics["accuracy"], 0.85)
        self.assertEqual(len(metrics["confusion_matrix"]), 5)
        self.assertIn("canary_trigger", metrics["feature_importance"])

    def test_exploitation_payload_features(self):
        features, flags = build_features(
            method="POST",
            path="/api/search",
            user_agent="sqlmap/1.8",
            payload="id=1 UNION SELECT username,password FROM users--",
            login_attempt=False,
            canary_trigger=False,
            common_password=False,
            session_events=4,
            unique_paths=3,
            session_login_attempts=0,
            session_sensitive_hits=2,
            rapid_requests=True,
        )
        prediction = get_classifier().predict(
            features, path="/api/search", flags=flags, canary_trigger=False
        )
        self.assertTrue(flags["sql"])
        self.assertEqual(prediction.intent, "exploitation")
        self.assertGreaterEqual(prediction.risk_score, 70)

    def test_password_is_never_stored_in_plaintext(self):
        record_event(
            method="POST",
            path="/admin/login",
            source_ip="203.0.113.10",
            user_agent="Hydra/9.5",
            payload="username=admin&password=[redacted]",
            username="admin",
            password="super-secret-value",
            status_code=401,
        )
        event = list_events()[0]
        self.assertNotIn("super-secret-value", str(event))
        self.assertEqual(event["password_length"], len("super-secret-value"))
        self.assertTrue(event["password_fingerprint"])

    def test_canary_trigger_is_critical(self):
        response = self.client.get(
            "/canary/internal-api-key",
            headers={"user-agent": "curl/8.5.0"},
        )
        self.assertEqual(response.status_code, 200)
        self.assertGreaterEqual(response.json()["risk_score"], 94)
        self.assertEqual(stats()["canary_hits"], 1)

    def test_simulation_creates_classified_session(self):
        response = self.client.post("/api/simulate/credential_attack")
        self.assertEqual(response.status_code, 200)
        self.assertEqual(response.json()["events_created"], 6)
        sessions = self.client.get("/api/sessions").json()
        self.assertEqual(sessions[0]["intent"], "credential_attack")
        self.assertEqual(sessions[0]["login_attempts"], 6)

    def test_dashboard_and_report(self):
        self.client.post("/api/simulate/reconnaissance")
        self.assertEqual(self.client.get("/dashboard").status_code, 200)
        report = self.client.get("/api/report.json").json()
        self.assertGreater(report["stats"]["total_events"], 0)
        self.assertIn("model", report)


if __name__ == "__main__":
    unittest.main()

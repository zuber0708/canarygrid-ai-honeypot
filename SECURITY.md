# Security and authorized use

CanaryGrid is a defensive deception and detection lab. All decoy organisations,
credentials, documents and tokens in this repository are synthetic.

- Deploy it only on systems and networks you own or are explicitly authorised to test.
- Set `CANARYGRID_ADMIN_TOKEN` before exposing the dashboard or API beyond a trusted lab network.
- Submitted passwords are never stored in plaintext; only length, common-password status and a one-way fingerprint are retained.
- Do not place real credentials, customer data or production secrets in decoy files.
- A honeypot can attract hostile traffic. Isolate it from production systems and monitor resource use.

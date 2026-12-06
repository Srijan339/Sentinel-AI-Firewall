# sentinel-firewall-core (working name)

The Sentinel-AI detection engine as a standalone Python package:

- Unicode normalisation (zero-width characters, homoglyphs, full-width forms).
- Detectors: personal data with checksums (Aadhaar Verhoeff, Luhn, IBAN mod-97), PAN,
  IFSC, UPI; health data; credentials; prompt-injection heuristics.
- Risk scoring, YAML policies (ALLOW / REDACT / BLOCK), and reversible redaction.

```python
from pathlib import Path

from sentinel_core.detectors.registry import default_detectors
from sentinel_core.engine.pipeline import analyze
from sentinel_core.engine.policy import load_policy

policy = load_policy(Path("apps/gateway/policies/default.yaml"))  # from the repo root
result = analyze("Email jane@example.com", policy, default_detectors())
print(result.decision.action, result.sanitized_text)  # REDACT Email <EMAIL_1>
```

It is not published yet; the name will change before any release. Known limits and
measured accuracy are in the repository README and `eval/RESULTS.md`.

Development, from this directory: `uv run pytest`, `uv run ruff check .`, `uv run mypy`.

MIT licensed, like the rest of the repository.

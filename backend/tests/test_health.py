from fastapi.testclient import TestClient

from sentinel import __version__


def test_health_returns_ok_without_any_api_key(client: TestClient) -> None:
    response = client.get("/health")

    assert response.status_code == 200
    body = response.json()
    assert body["status"] == "ok"
    assert body["version"] == __version__
    assert body["provider"] == "mock"


def test_health_never_exposes_secret_values(client: TestClient) -> None:
    text = client.get("/health").text.lower()

    assert "api_key" not in text
    assert "aiza" not in text

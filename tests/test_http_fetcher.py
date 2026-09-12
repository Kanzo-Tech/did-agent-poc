from urllib.error import HTTPError, URLError

import pytest

from did_agent.http_fetcher import fetch_json_document
from did_agent.resolver import DidResolutionError


DOCUMENT_URL = "https://example.com/did.json"


class FakeResponse:
    def __init__(
        self,
        payload: bytes,
        content_length: str | None = None,
    ) -> None:
        self.payload = payload
        self.headers: dict[str, str] = {}

        if content_length is not None:
            self.headers["Content-Length"] = content_length

    def __enter__(self):
        return self

    def __exit__(self, exc_type, exc_value, traceback):
        return False

    def read(self, size: int = -1) -> bytes:
        if size < 0:
            return self.payload

        return self.payload[:size]


def test_fetch_json_document(monkeypatch) -> None:
    captured_request: dict[str, object] = {}

    def fake_urlopen(request, timeout):
        captured_request["url"] = request.full_url
        captured_request["timeout"] = timeout

        return FakeResponse(
            b'{"id":"did:web:example.com"}',
            content_length="28",
        )

    monkeypatch.setattr(
        "did_agent.http_fetcher.urlopen",
        fake_urlopen,
    )

    document = fetch_json_document(
        DOCUMENT_URL,
        timeout=3.0,
    )

    assert document == {
        "id": "did:web:example.com",
    }
    assert captured_request["url"] == DOCUMENT_URL
    assert captured_request["timeout"] == 3.0


def test_rejects_non_https_url() -> None:
    with pytest.raises(DidResolutionError) as error:
        fetch_json_document("http://example.com/did.json")

    assert error.value.code == "invalidDidDocument"


def test_rejects_invalid_json(monkeypatch) -> None:
    def fake_urlopen(request, timeout):
        return FakeResponse(b"not-json")

    monkeypatch.setattr(
        "did_agent.http_fetcher.urlopen",
        fake_urlopen,
    )

    with pytest.raises(DidResolutionError) as error:
        fetch_json_document(DOCUMENT_URL)

    assert error.value.code == "invalidDidDocument"


def test_rejects_oversized_document(monkeypatch) -> None:
    def fake_urlopen(request, timeout):
        return FakeResponse(
            b'{"id":"did:web:example.com"}',
            content_length="1001",
        )

    monkeypatch.setattr(
        "did_agent.http_fetcher.urlopen",
        fake_urlopen,
    )

    with pytest.raises(DidResolutionError) as error:
        fetch_json_document(
            DOCUMENT_URL,
            max_document_bytes=1000,
        )

    assert error.value.code == "invalidDidDocument"


def test_maps_http_not_found(monkeypatch) -> None:
    def fake_urlopen(request, timeout):
        raise HTTPError(
            DOCUMENT_URL,
            404,
            "Not Found",
            hdrs=None,
            fp=None,
        )

    monkeypatch.setattr(
        "did_agent.http_fetcher.urlopen",
        fake_urlopen,
    )

    with pytest.raises(DidResolutionError) as error:
        fetch_json_document(DOCUMENT_URL)

    assert error.value.code == "notFound"


def test_maps_network_error(monkeypatch) -> None:
    def fake_urlopen(request, timeout):
        raise URLError("Connection failed")

    monkeypatch.setattr(
        "did_agent.http_fetcher.urlopen",
        fake_urlopen,
    )

    with pytest.raises(DidResolutionError) as error:
        fetch_json_document(DOCUMENT_URL)

    assert error.value.code == "internalError"
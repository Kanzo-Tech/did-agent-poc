import json
from typing import Any
from urllib.error import HTTPError, URLError
from urllib.parse import urlparse
from urllib.request import Request, urlopen

from did_agent.resolver import DidResolutionError


DEFAULT_TIMEOUT_SECONDS = 10.0
DEFAULT_MAX_DOCUMENT_BYTES = 1_000_000

ACCEPT_HEADER = (
    "application/did+ld+json, "
    "application/json;q=0.9"
)

USER_AGENT = "did-agent-poc/0.1.0"


def fetch_json_document(
    url: str,
    timeout: float = DEFAULT_TIMEOUT_SECONDS,
    max_document_bytes: int = DEFAULT_MAX_DOCUMENT_BYTES,
) -> dict[str, Any]:
    _validate_url(url)

    request = Request(
        url,
        headers={
            "Accept": ACCEPT_HEADER,
            "User-Agent": USER_AGENT,
        },
        method="GET",
    )

    try:
        with urlopen(request, timeout=timeout) as response:
            content_length = response.headers.get("Content-Length")

            if content_length is not None:
                try:
                    announced_size = int(content_length)
                except ValueError:
                    announced_size = None

                if (
                    announced_size is not None
                    and announced_size > max_document_bytes
                ):
                    raise DidResolutionError(
                        "invalidDidDocument",
                        "The remote JSON document exceeds the permitted size.",
                    )

            payload = response.read(max_document_bytes + 1)

    except DidResolutionError:
        raise

    except HTTPError as exc:
        if exc.code in {404, 410}:
            raise DidResolutionError(
                "notFound",
                f"The remote resource was not found: '{url}'.",
            ) from exc

        raise DidResolutionError(
            "internalError",
            f"The remote server returned HTTP status {exc.code}.",
        ) from exc

    except (URLError, TimeoutError, OSError) as exc:
        raise DidResolutionError(
            "internalError",
            f"Unable to retrieve the remote resource: '{url}'.",
        ) from exc

    if len(payload) > max_document_bytes:
        raise DidResolutionError(
            "invalidDidDocument",
            "The remote JSON document exceeds the permitted size.",
        )

    try:
        document = json.loads(payload)
    except (json.JSONDecodeError, UnicodeDecodeError) as exc:
        raise DidResolutionError(
            "invalidDidDocument",
            f"The remote resource is not valid JSON: '{url}'.",
        ) from exc

    if not isinstance(document, dict):
        raise DidResolutionError(
            "invalidDidDocument",
            "The remote JSON document must contain an object at its root.",
        )

    return document


def _validate_url(url: str) -> None:
    if not isinstance(url, str) or not url:
        raise DidResolutionError(
            "invalidDidDocument",
            "The remote resource URL must be a non-empty string.",
        )

    parsed_url = urlparse(url)

    if parsed_url.scheme != "https" or not parsed_url.netloc:
        raise DidResolutionError(
            "invalidDidDocument",
            "Remote DID resources must use an absolute HTTPS URL.",
        )

    if parsed_url.username is not None or parsed_url.password is not None:
        raise DidResolutionError(
            "invalidDidDocument",
            "Remote resource URLs cannot contain user credentials.",
        )

    if parsed_url.fragment:
        raise DidResolutionError(
            "invalidDidDocument",
            "Remote resource URLs cannot contain fragments.",
        )
from typing import Any

from fastapi import FastAPI
from fastapi.responses import JSONResponse

from did_agent.http_fetcher import fetch_json_document
from did_agent.resolver import (
    DidResolutionError,
    resolve_agent_did,
)


app = FastAPI(
    title="did:agent Proof of Concept",
    description="Experimental implementation of the did:agent method.",
    version="0.1.0",
)


@app.get("/health", tags=["system"])
def health() -> dict[str, str]:
    return {
        "status": "ok",
        "service": "did-agent-poc",
    }


@app.get(
    "/1.0/identifiers/{did:path}",
    tags=["resolution"],
    response_model=None,
)
def resolve_identifier(
    did: str,
) -> dict[str, Any] | JSONResponse:
    try:
        return resolve_agent_did(
            did=did,
            fetch_json=fetch_json_document,
        )
    except DidResolutionError as error:
        return JSONResponse(
            status_code=_resolution_error_status(error.code),
            content={
                "didResolutionMetadata": {
                    "error": error.code,
                    "message": str(error),
                },
                "didDocument": None,
                "didDocumentMetadata": {},
            },
        )


def _resolution_error_status(error_code: str) -> int:
    status_by_error = {
        "invalidDid": 400,
        "methodNotSupported": 501,
        "notFound": 404,
        "invalidDidDocument": 502,
        "internalError": 502,
    }

    return status_by_error.get(error_code, 500)
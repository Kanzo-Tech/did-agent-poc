import json
import sys
from pathlib import Path
from typing import Any

import pytest

from did_agent.cli import main
from did_agent.credentials import VerifiedCredential


CONTROLLER_DID = (
    "did:web:raw.githubusercontent.com:"
    "Kanzo-Tech:did-agent-poc:main:demo:controller"
)

AGENT_DID = (
    "did:agent:web:raw.githubusercontent.com:"
    "Kanzo-Tech:did-agent-poc:main:demo:controller:planner-01"
)

VERIFICATION_METHOD_ID = (
    f"{CONTROLLER_DID}#controller-key-1"
)


def test_verify_credential_command(
    monkeypatch,
    capsys,
) -> None:
    captured_call: dict[str, Any] = {}

    verified_credential = VerifiedCredential(
        protected_header={
            "alg": "ES256",
            "kid": VERIFICATION_METHOD_ID,
            "typ": "vc+jwt",
            "cty": "vc",
        },
        credential={
            "id": "urn:uuid:test-credential",
            "issuer": CONTROLLER_DID,
            "credentialSubject": {
                "id": AGENT_DID,
            },
        },
    )

    def fake_verify_credential_file(**kwargs):
        captured_call.update(kwargs)
        return verified_credential

    monkeypatch.setattr(
        "did_agent.cli.verify_credential_file",
        fake_verify_credential_file,
    )
    monkeypatch.setattr(
        sys,
        "argv",
        [
            "did-agent",
            "verify-credential",
            "--credential",
            "credential.vc.jwt",
            "--controller-document",
            "controller-did.json",
            "--issuer",
            CONTROLLER_DID,
            "--subject",
            AGENT_DID,
        ],
    )

    main()

    output = capsys.readouterr()
    result = json.loads(output.out)

    assert captured_call["credential_path"] == (
        Path("credential.vc.jwt")
    )
    assert captured_call[
        "controller_document_path"
    ] == Path("controller-did.json")
    assert captured_call["expected_issuer"] == (
        CONTROLLER_DID
    )
    assert captured_call["expected_subject"] == (
        AGENT_DID
    )

    assert result["verified"] is True
    assert result["verificationMethod"] == (
        VERIFICATION_METHOD_ID
    )
    assert result["credential"] == (
        verified_credential.credential
    )
    assert output.err == ""


def test_verify_credential_command_error(
    monkeypatch,
    capsys,
) -> None:
    def fake_verify_credential_file(**kwargs):
        raise ValueError(
            "credential signature is invalid"
        )

    monkeypatch.setattr(
        "did_agent.cli.verify_credential_file",
        fake_verify_credential_file,
    )
    monkeypatch.setattr(
        sys,
        "argv",
        [
            "did-agent",
            "verify-credential",
            "--credential",
            "credential.vc.jwt",
        ],
    )

    with pytest.raises(SystemExit) as exit_info:
        main()

    output = capsys.readouterr()

    assert exit_info.value.code == 1
    assert output.out == ""
    assert (
        "Credential verification failed: "
        "credential signature is invalid"
        in output.err
    )
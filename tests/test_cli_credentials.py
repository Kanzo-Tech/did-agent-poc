import sys
from pathlib import Path
from types import SimpleNamespace
from typing import Any

from did_agent.cli import main
from did_agent.config import settings


PASSWORD = b"controller-password-value"


def make_result() -> SimpleNamespace:
    return SimpleNamespace(
        registration_document_path=Path(
            "identities/agent-registration.vc.json"
        ),
        registration_token_path=Path(
            "identities/agent-registration.vc.jwt"
        ),
        capability_document_path=Path(
            "identities/agent-capability.vc.json"
        ),
        capability_token_path=Path(
            "identities/agent-capability.vc.jwt"
        ),
        credential_index_path=Path(
            "identities/credentials.json"
        ),
    )


def test_provision_credentials_command(
    monkeypatch,
    capsys,
) -> None:
    captured_call: dict[str, Any] = {}

    def fake_request_password(subject: str) -> bytes:
        captured_call["password_subject"] = subject
        return PASSWORD

    def fake_provision_demo_credentials(**kwargs):
        captured_call.update(kwargs)
        return make_result()

    monkeypatch.setattr(
        "did_agent.cli.request_private_key_password",
        fake_request_password,
    )
    monkeypatch.setattr(
        "did_agent.cli.provision_demo_credentials",
        fake_provision_demo_credentials,
    )
    monkeypatch.setattr(
        sys,
        "argv",
        [
            "did-agent",
            "provision-credentials",
            "--agent-id",
            "custom-agent",
            "--identity-repository",
            "../custom-identities",
        ],
    )

    main()

    output = capsys.readouterr()

    assert captured_call["password_subject"] == (
        "Controller"
    )
    assert captured_call["settings"] is settings
    assert captured_call["agent_id"] == "custom-agent"
    assert captured_call[
        "controller_private_key_password"
    ] == PASSWORD
    assert captured_call[
        "identity_repository_directory"
    ] == Path("../custom-identities")

    assert (
        "Demonstration credentials "
        "provisioned successfully."
        in output.out
    )
    assert "agent-registration.vc.jwt" in output.out
    assert "agent-capability.vc.jwt" in output.out
    assert output.err == ""


def test_provision_credentials_command_defaults(
    monkeypatch,
) -> None:
    captured_call: dict[str, Any] = {}

    monkeypatch.setattr(
        "did_agent.cli.request_private_key_password",
        lambda subject: PASSWORD,
    )

    def fake_provision_demo_credentials(**kwargs):
        captured_call.update(kwargs)
        return make_result()

    monkeypatch.setattr(
        "did_agent.cli.provision_demo_credentials",
        fake_provision_demo_credentials,
    )
    monkeypatch.setattr(
        sys,
        "argv",
        [
            "did-agent",
            "provision-credentials",
        ],
    )

    main()

    assert captured_call["agent_id"] == (
        settings.default_agent_id
    )
    assert captured_call[
        "identity_repository_directory"
    ] == Path("../did-agent-demo-identities")
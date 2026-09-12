import pytest

from did_agent.config import AppSettings, validate_agent_id


settings = AppSettings()


def test_controller_did() -> None:
    assert settings.controller_did == (
        "did:web:raw.githubusercontent.com:"
        "Kanzo-Tech:did-agent-poc:main:demo:controller"
    )


def test_controller_document_url() -> None:
    assert settings.controller_document_url == (
        "https://raw.githubusercontent.com/"
        "Kanzo-Tech/did-agent-poc/main/demo/controller/did.json"
    )


def test_registry_url() -> None:
    assert settings.registry_url == (
        "https://raw.githubusercontent.com/"
        "Kanzo-Tech/did-agent-poc/main/demo/controller/registry.json"
    )


def test_agent_did() -> None:
    assert settings.agent_did("planner-01") == (
        "did:agent:web:raw.githubusercontent.com:"
        "Kanzo-Tech:did-agent-poc:main:demo:controller:planner-01"
    )


def test_agent_document_url() -> None:
    assert settings.agent_document_url("planner-01") == (
        "https://raw.githubusercontent.com/"
        "Kanzo-Tech/did-agent-demo-identities/"
        "main/agents/planner-01/did.json"
    )


def test_agent_document_url_with_revision() -> None:
    assert settings.agent_document_url(
        "planner-01",
        revision="abc123",
    ) == (
        "https://raw.githubusercontent.com/"
        "Kanzo-Tech/did-agent-demo-identities/"
        "abc123/agents/planner-01/did.json"
    )


@pytest.mark.parametrize(
    "invalid_agent_id",
    [
        "Planner-01",
        "planner:01",
        "planner/01",
        "../planner",
        "planner 01",
        "",
    ],
)
def test_invalid_agent_ids(invalid_agent_id: str) -> None:
    with pytest.raises(ValueError):
        validate_agent_id(invalid_agent_id)
def test_settings_from_environment_use_defaults(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    environment_variables = [
        "DID_AGENT_GITHUB_OWNER",
        "DID_AGENT_CONTROLLER_REPOSITORY",
        "DID_AGENT_IDENTITY_REPOSITORY",
        "DID_AGENT_GITHUB_BRANCH",
        "DID_AGENT_CONTROLLER_PATH",
        "DID_AGENT_DEFAULT_AGENT_ID",
    ]

    for variable in environment_variables:
        monkeypatch.delenv(variable, raising=False)

    loaded_settings = AppSettings.from_environment()

    assert loaded_settings == AppSettings()
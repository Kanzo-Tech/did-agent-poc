import json
from pathlib import Path

import pytest
from cryptography.hazmat.primitives import serialization

from did_agent.config import AppSettings
from did_agent.provisioning import (
    provision_agent,
    provision_controller,
)


PASSWORD = b"controller-test-password"
settings = AppSettings()


def provision_test_controller(tmp_path: Path):
    return provision_controller(
        settings=settings,
        private_key_password=PASSWORD,
        public_directory=tmp_path / "public",
        private_directory=tmp_path / "private",
    )


def provision_test_agent(tmp_path: Path):
    identity_repository = tmp_path / "identities"
    identity_repository.mkdir()

    return provision_agent(
        settings=settings,
        agent_id="planner-01",
        private_key_password=PASSWORD,
        identity_repository_directory=identity_repository,
        private_base_directory=tmp_path / "private-agents",
    )


def test_controller_provisioning_creates_files(
    tmp_path: Path,
) -> None:
    result = provision_test_controller(tmp_path)

    assert result.document_path.is_file()
    assert result.public_key_path.is_file()
    assert result.private_key_path.is_file()


def test_controller_document_contains_only_public_material(
    tmp_path: Path,
) -> None:
    result = provision_test_controller(tmp_path)
    document = json.loads(
        result.document_path.read_text(encoding="utf-8")
    )
    serialized_document = json.dumps(document)

    assert document["id"] == settings.controller_did
    assert "private" not in serialized_document.lower()
    assert '"d"' not in serialized_document


def test_controller_private_key_is_encrypted(
    tmp_path: Path,
) -> None:
    result = provision_test_controller(tmp_path)

    private_pem = result.private_key_path.read_bytes()
    public_pem = result.public_key_path.read_bytes()

    private_key = serialization.load_pem_private_key(
        private_pem,
        password=PASSWORD,
    )
    public_key = serialization.load_pem_public_key(
        public_pem
    )

    assert private_pem.startswith(
        b"-----BEGIN ENCRYPTED PRIVATE KEY-----"
    )
    assert (
        private_key.public_key().public_numbers()
        == public_key.public_numbers()
    )


def test_controller_refuses_overwrite(
    tmp_path: Path,
) -> None:
    provision_test_controller(tmp_path)

    with pytest.raises(
        FileExistsError,
        match="refusing to overwrite",
    ):
        provision_test_controller(tmp_path)


def test_provisioning_rejects_empty_password(
    tmp_path: Path,
) -> None:
    with pytest.raises(
        ValueError,
        match="must not be empty",
    ):
        provision_controller(
            settings=settings,
            private_key_password=b"",
            public_directory=tmp_path / "public",
            private_directory=tmp_path / "private",
        )


def test_agent_provisioning_creates_files(
    tmp_path: Path,
) -> None:
    result = provision_test_agent(tmp_path)

    assert result.document_path.is_file()
    assert result.public_key_path.is_file()
    assert result.private_key_path.is_file()


def test_agent_private_key_is_encrypted(
    tmp_path: Path,
) -> None:
    result = provision_test_agent(tmp_path)

    private_pem = result.private_key_path.read_bytes()
    public_pem = result.public_key_path.read_bytes()

    private_key = serialization.load_pem_private_key(
        private_pem,
        password=PASSWORD,
    )
    public_key = serialization.load_pem_public_key(
        public_pem
    )

    assert private_pem.startswith(
        b"-----BEGIN ENCRYPTED PRIVATE KEY-----"
    )
    assert (
        private_key.public_key().public_numbers()
        == public_key.public_numbers()
    )


def test_agent_refuses_overwrite(
    tmp_path: Path,
) -> None:
    identity_repository = tmp_path / "identities"
    identity_repository.mkdir()

    provision_agent(
        settings=settings,
        agent_id="planner-01",
        private_key_password=PASSWORD,
        identity_repository_directory=identity_repository,
        private_base_directory=tmp_path / "private-agents",
    )

    with pytest.raises(
        FileExistsError,
        match="refusing to overwrite",
    ):
        provision_agent(
            settings=settings,
            agent_id="planner-01",
            private_key_password=PASSWORD,
            identity_repository_directory=identity_repository,
            private_base_directory=tmp_path / "private-agents",
        )
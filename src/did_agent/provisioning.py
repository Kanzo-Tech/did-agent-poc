import json
import os
from collections.abc import Sequence
from dataclasses import dataclass
from pathlib import Path

from did_agent.config import AppSettings, validate_agent_id
from did_agent.crypto import generate_p256_key_pair
from did_agent.documents import (
    build_agent_did_document,
    build_controller_did_document,
)


@dataclass(frozen=True, slots=True)
class ControllerProvisioningResult:
    document_path: Path
    public_key_path: Path
    private_key_path: Path


@dataclass(frozen=True, slots=True)
class AgentProvisioningResult:
    document_path: Path
    public_key_path: Path
    private_key_path: Path


def validate_private_key_password(
    private_key_password: bytes,
) -> None:
    if not private_key_password:
        raise ValueError(
            "private_key_password must not be empty"
        )


def ensure_paths_do_not_exist(
    paths: Sequence[Path],
) -> None:
    existing_paths = [
        path for path in paths if path.exists()
    ]

    if existing_paths:
        formatted_paths = ", ".join(
            str(path) for path in existing_paths
        )
        raise FileExistsError(
            "refusing to overwrite existing files: "
            f"{formatted_paths}"
        )


def write_json_document(
    path: Path,
    document: dict,
) -> None:
    path.write_text(
        json.dumps(
            document,
            indent=2,
            ensure_ascii=False,
        )
        + "\n",
        encoding="utf-8",
    )


def provision_controller(
    settings: AppSettings,
    private_key_password: bytes,
    public_directory: Path = Path("demo/controller"),
    private_directory: Path = Path(
        "generated/private/controller"
    ),
) -> ControllerProvisioningResult:
    validate_private_key_password(private_key_password)

    document_path = public_directory / "did.json"
    public_key_path = (
        public_directory / "controller-public.pem"
    )
    private_key_path = (
        private_directory / "controller-private.pem"
    )

    ensure_paths_do_not_exist(
        (
            document_path,
            public_key_path,
            private_key_path,
        )
    )

    key_pair = generate_p256_key_pair()
    did_document = build_controller_did_document(
        settings=settings,
        public_jwk=key_pair.public_jwk,
    )

    public_directory.mkdir(parents=True, exist_ok=True)
    private_directory.mkdir(parents=True, exist_ok=True)

    private_key_path.write_bytes(
        key_pair.private_key_pem(
            password=private_key_password
        )
    )
    os.chmod(private_key_path, 0o600)

    public_key_path.write_bytes(
        key_pair.public_key_pem()
    )
    write_json_document(
        document_path,
        did_document,
    )

    return ControllerProvisioningResult(
        document_path=document_path,
        public_key_path=public_key_path,
        private_key_path=private_key_path,
    )


def provision_agent(
    settings: AppSettings,
    agent_id: str,
    private_key_password: bytes,
    identity_repository_directory: Path = Path(
        "../did-agent-demo-identities"
    ),
    private_base_directory: Path = Path(
        "generated/private/agents"
    ),
) -> AgentProvisioningResult:
    validate_private_key_password(private_key_password)
    validated_agent_id = validate_agent_id(agent_id)

    if not identity_repository_directory.is_dir():
        raise FileNotFoundError(
            "identity repository directory does not exist: "
            f"{identity_repository_directory}"
        )

    public_directory = (
        identity_repository_directory
        / "agents"
        / validated_agent_id
    )
    private_directory = (
        private_base_directory / validated_agent_id
    )

    document_path = public_directory / "did.json"
    public_key_path = (
        public_directory / "agent-public.pem"
    )
    private_key_path = (
        private_directory / "agent-private.pem"
    )

    ensure_paths_do_not_exist(
        (
            document_path,
            public_key_path,
            private_key_path,
        )
    )

    key_pair = generate_p256_key_pair()
    did_document = build_agent_did_document(
        settings=settings,
        agent_id=validated_agent_id,
        public_jwk=key_pair.public_jwk,
        profiles=("basic",),
        status="active",
    )

    public_directory.mkdir(parents=True, exist_ok=True)
    private_directory.mkdir(parents=True, exist_ok=True)

    private_key_path.write_bytes(
        key_pair.private_key_pem(
            password=private_key_password
        )
    )
    os.chmod(private_key_path, 0o600)

    public_key_path.write_bytes(
        key_pair.public_key_pem()
    )
    write_json_document(
        document_path,
        did_document,
    )

    return AgentProvisioningResult(
        document_path=document_path,
        public_key_path=public_key_path,
        private_key_path=private_key_path,
    )
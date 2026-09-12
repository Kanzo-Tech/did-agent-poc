import re
from dataclasses import dataclass
from os import getenv

from dotenv import load_dotenv


load_dotenv()

_AGENT_ID_PATTERN = re.compile(
    r"^[a-z0-9][a-z0-9_-]{0,63}$"
)


def validate_agent_id(agent_id: str) -> str:
    if not _AGENT_ID_PATTERN.fullmatch(agent_id):
        raise ValueError(
            "agent_id must contain between 1 and 64 "
            "lowercase letters, numbers, hyphens or underscores"
        )

    return agent_id


@dataclass(frozen=True, slots=True)
class AppSettings:
    github_owner: str = "Kanzo-Tech"
    controller_repository: str = "did-agent-poc"
    identity_repository: str = "did-agent-demo-identities"
    branch: str = "main"
    controller_path: str = "demo/controller"
    default_agent_id: str = "planner-01"

    @classmethod
    def from_environment(cls) -> "AppSettings":
        defaults = cls()

        return cls(
            github_owner=(
                getenv("DID_AGENT_GITHUB_OWNER")
                or defaults.github_owner
            ),
            controller_repository=(
                getenv("DID_AGENT_CONTROLLER_REPOSITORY")
                or defaults.controller_repository
            ),
            identity_repository=(
                getenv("DID_AGENT_IDENTITY_REPOSITORY")
                or defaults.identity_repository
            ),
            branch=(
                getenv("DID_AGENT_GITHUB_BRANCH")
                or defaults.branch
            ),
            controller_path=(
                getenv("DID_AGENT_CONTROLLER_PATH")
                or defaults.controller_path
            ),
            default_agent_id=(
                getenv("DID_AGENT_DEFAULT_AGENT_ID")
                or defaults.default_agent_id
            ),
        )

    @property
    def raw_github_base_url(self) -> str:
        return "https://raw.githubusercontent.com"

    @property
    def normalized_controller_path(self) -> str:
        return self.controller_path.strip("/")

    @property
    def controller_did(self) -> str:
        path_as_did = self.normalized_controller_path.replace(
            "/",
            ":",
        )

        return (
            "did:web:raw.githubusercontent.com:"
            f"{self.github_owner}:"
            f"{self.controller_repository}:"
            f"{self.branch}:"
            f"{path_as_did}"
        )

    @property
    def controller_document_url(self) -> str:
        return (
            f"{self.raw_github_base_url}/"
            f"{self.github_owner}/"
            f"{self.controller_repository}/"
            f"{self.branch}/"
            f"{self.normalized_controller_path}/did.json"
        )

    @property
    def registry_url(self) -> str:
        return (
            f"{self.raw_github_base_url}/"
            f"{self.github_owner}/"
            f"{self.controller_repository}/"
            f"{self.branch}/"
            f"{self.normalized_controller_path}/registry.json"
        )

    def agent_did(self, agent_id: str) -> str:
        validated_agent_id = validate_agent_id(agent_id)
        embedded_controller = self.controller_did.removeprefix(
            "did:"
        )

        return (
            f"did:agent:{embedded_controller}:"
            f"{validated_agent_id}"
        )

    def agent_document_url(
        self,
        agent_id: str,
        revision: str | None = None,
    ) -> str:
        validated_agent_id = validate_agent_id(agent_id)
        selected_revision = revision or self.branch

        return (
            f"{self.raw_github_base_url}/"
            f"{self.github_owner}/"
            f"{self.identity_repository}/"
            f"{selected_revision}/"
            f"agents/{validated_agent_id}/did.json"
        )


settings = AppSettings.from_environment()
import argparse

from did_agent.config import settings
from did_agent.registry import provision_agent_registry


def main() -> None:
    parser = argparse.ArgumentParser(
        description="Provision the did:agent registry"
    )
    parser.add_argument(
        "--agent-id",
        default=settings.default_agent_id,
    )
    parser.add_argument(
        "--version-id",
        required=True,
    )
    parser.add_argument(
        "--created",
        required=True,
    )

    arguments = parser.parse_args()

    try:
        registry_path = provision_agent_registry(
            settings=settings,
            agent_id=arguments.agent_id,
            version_id=arguments.version_id,
            created=arguments.created,
        )
    except (ValueError, FileExistsError) as exc:
        raise SystemExit(
            f"Registry provisioning failed: {exc}"
        ) from exc

    print("Agent registry provisioned successfully.")
    print(f"Registry: {registry_path}")
    print(
        "Registered DID: "
        f"{settings.agent_did(arguments.agent_id)}"
    )


if __name__ == "__main__":
    main()
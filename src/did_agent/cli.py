import argparse
import json
import sys
from getpass import getpass
from pathlib import Path

from did_agent.config import settings
from did_agent.http_fetcher import fetch_json_document
from did_agent.provisioning import (
    provision_agent,
    provision_controller,
)
from did_agent.resolver import (
    DidResolutionError,
    resolve_agent_did,
)


MINIMUM_PASSWORD_LENGTH = 16


def request_private_key_password(
    subject: str,
) -> bytes:
    password = getpass(
        f"{subject} private key password: "
    )

    if len(password) < MINIMUM_PASSWORD_LENGTH:
        raise SystemExit(
            "Password must contain at least "
            f"{MINIMUM_PASSWORD_LENGTH} characters."
        )

    confirmation = getpass(
        f"Confirm {subject.lower()} private key password: "
    )

    if password != confirmation:
        raise SystemExit("Passwords do not match.")

    return password.encode("utf-8")


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="did-agent",
        description="did:agent proof-of-concept utilities",
    )

    subparsers = parser.add_subparsers(
        dest="command",
        required=True,
    )

    subparsers.add_parser(
        "provision-controller",
        help="Generate the controller identity",
    )

    agent_parser = subparsers.add_parser(
        "provision-agent",
        help="Generate an agent identity",
    )
    agent_parser.add_argument(
        "--agent-id",
        default=settings.default_agent_id,
    )
    agent_parser.add_argument(
        "--identity-repository",
        type=Path,
        default=Path("../did-agent-demo-identities"),
    )

    resolve_parser = subparsers.add_parser(
        "resolve",
        help="Resolve a did:agent identifier",
    )
    resolve_parser.add_argument(
        "--did",
        required=True,
        help="Complete did:agent identifier to resolve",
    )

    return parser


def main() -> None:
    parser = build_parser()
    arguments = parser.parse_args()

    if arguments.command == "provision-controller":
        password = request_private_key_password(
            "Controller"
        )
        result = provision_controller(
            settings=settings,
            private_key_password=password,
        )

        print()
        print("Controller identity provisioned successfully.")
        print(f"DID: {settings.controller_did}")
        print(f"DID Document: {result.document_path}")
        print(f"Public key: {result.public_key_path}")
        print(f"Private key: {result.private_key_path}")
        return

    if arguments.command == "provision-agent":
        password = request_private_key_password("Agent")
        result = provision_agent(
            settings=settings,
            agent_id=arguments.agent_id,
            private_key_password=password,
            identity_repository_directory=(
                arguments.identity_repository
            ),
        )

        print()
        print("Agent identity provisioned successfully.")
        print(
            "DID: "
            f"{settings.agent_did(arguments.agent_id)}"
        )
        print(f"DID Document: {result.document_path}")
        print(f"Public key: {result.public_key_path}")
        print(f"Private key: {result.private_key_path}")
        return

    if arguments.command == "resolve":
        try:
            result = resolve_agent_did(
                did=arguments.did,
                fetch_json=fetch_json_document,
            )
        except DidResolutionError as error:
            error_result = {
                "didResolutionMetadata": {
                    "error": error.code,
                    "message": str(error),
                },
                "didDocument": None,
                "didDocumentMetadata": {},
            }

            print(
                json.dumps(
                    error_result,
                    indent=2,
                    ensure_ascii=False,
                ),
                file=sys.stderr,
            )
            raise SystemExit(1)

        print(
            json.dumps(
                result,
                indent=2,
                ensure_ascii=False,
            )
        )


if __name__ == "__main__":
    main()
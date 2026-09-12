import argparse
from pathlib import Path

from did_agent.validation import validate_artifact_files


def main() -> None:
    parser = argparse.ArgumentParser(
        description=(
            "Validate a DID Document and its public key"
        )
    )
    parser.add_argument(
        "--document",
        type=Path,
        required=True,
    )
    parser.add_argument(
        "--public-key",
        type=Path,
        required=True,
    )
    parser.add_argument(
        "--expected-did",
        required=True,
    )
    parser.add_argument(
        "--expected-controller",
    )

    arguments = parser.parse_args()

    try:
        result = validate_artifact_files(
            document_path=arguments.document,
            public_key_path=arguments.public_key,
            expected_did=arguments.expected_did,
            expected_controller=(
                arguments.expected_controller
            ),
        )
    except (OSError, ValueError) as exc:
        raise SystemExit(
            f"Artifact validation failed: {exc}"
        ) from exc

    print("Artifact validation succeeded.")
    print(f"DID: {result.did}")
    print(
        "Verification method: "
        f"{result.verification_method_id}"
    )


if __name__ == "__main__":
    main()
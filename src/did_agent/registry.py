import json
import re
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from did_agent.config import AppSettings, validate_agent_id


_COMMIT_SHA_PATTERN = re.compile(r"^[0-9a-f]{40}$")


def validate_version_id(version_id: str) -> str:
    if not _COMMIT_SHA_PATTERN.fullmatch(version_id):
        raise ValueError(
            "version_id must be a 40-character "
            "lowercase Git commit SHA"
        )

    return version_id


def normalize_datetime(value: str) -> str:
    try:
        parsed_value = datetime.fromisoformat(
            value.replace("Z", "+00:00")
        )
    except ValueError as exc:
        raise ValueError(
            "timestamp must use ISO 8601 format"
        ) from exc

    if (
        parsed_value.tzinfo is None
        or parsed_value.utcoffset() is None
    ):
        raise ValueError(
            "timestamp must include a timezone"
        )

    utc_value = parsed_value.astimezone(timezone.utc)

    return (
        utc_value.isoformat(timespec="seconds")
        .replace("+00:00", "Z")
    )


def build_agent_registry(
    settings: AppSettings,
    agent_id: str,
    version_id: str,
    created: str,
    updated: str | None = None,
    deactivated: bool = False,
) -> dict[str, Any]:
    validated_agent_id = validate_agent_id(agent_id)
    validated_version_id = validate_version_id(version_id)
    normalized_created = normalize_datetime(created)
    normalized_updated = normalize_datetime(
        updated or created
    )

    agent_did = settings.agent_did(
        validated_agent_id
    )
    document_url = settings.agent_document_url(
        validated_agent_id,
        revision=validated_version_id,
    )

    return {
        "id": f"{settings.controller_did}#agent-registry",
        "type": "AgentRegistry",
        "controller": settings.controller_did,
        "registryVersion": "1.0",
        "updated": normalized_updated,
        "agents": {
            validated_agent_id: {
                "id": agent_did,
                "didDocumentUrl": document_url,
                "created": normalized_created,
                "updated": normalized_updated,
                "versionId": validated_version_id,
                "deactivated": deactivated,
            }
        },
    }


def provision_agent_registry(
    settings: AppSettings,
    agent_id: str,
    version_id: str,
    created: str,
    updated: str | None = None,
    deactivated: bool = False,
    output_path: Path = Path(
        "demo/controller/registry.json"
    ),
) -> Path:
    if output_path.exists():
        raise FileExistsError(
            "refusing to overwrite existing registry: "
            f"{output_path}"
        )

    registry = build_agent_registry(
        settings=settings,
        agent_id=agent_id,
        version_id=version_id,
        created=created,
        updated=updated,
        deactivated=deactivated,
    )

    output_path.parent.mkdir(
        parents=True,
        exist_ok=True,
    )
    output_path.write_text(
        json.dumps(
            registry,
            indent=2,
            ensure_ascii=False,
        )
        + "\n",
        encoding="utf-8",
    )

    return output_path
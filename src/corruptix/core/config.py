"""Validated environment-driven application configuration."""

import os
from dataclasses import dataclass

from platformdirs import user_data_path

from corruptix.core.exceptions import ConfigurationError

DEFAULT_MAX_ARTIFACT_BYTES = 1024 * 1024


@dataclass(frozen=True, slots=True)
class AppConfig:
    """Settings shared by CLI and future interfaces."""

    max_artifact_bytes: int = DEFAULT_MAX_ARTIFACT_BYTES
    data_dir: str = str(user_data_path("corruptix", ensure_exists=False))

    @classmethod
    def from_env(cls) -> "AppConfig":
        """Load bounded settings without creating directories."""
        raw = os.getenv("CORRUPTIX_MAX_ARTIFACT_BYTES", str(DEFAULT_MAX_ARTIFACT_BYTES))
        try:
            limit = int(raw)
        except ValueError as exc:
            raise ConfigurationError(
                "CORRUPTIX_MAX_ARTIFACT_BYTES must be an integer"
            ) from exc
        if not 1 <= limit <= 100 * 1024 * 1024:
            raise ConfigurationError(
                "CORRUPTIX_MAX_ARTIFACT_BYTES must be between 1 and 104857600"
            )
        return cls(
            max_artifact_bytes=limit,
            data_dir=os.getenv(
                "CORRUPTIX_DATA_DIR",
                str(user_data_path("corruptix", ensure_exists=False)),
            ),
        )

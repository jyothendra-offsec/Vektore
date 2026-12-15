"""Application settings, read from environment variables prefixed VEKTORE_."""

from pathlib import Path
from typing import Annotated

from pydantic import AliasChoices, Field, field_validator
from pydantic_settings import BaseSettings, NoDecode, SettingsConfigDict


class Settings(BaseSettings):
    model_config = SettingsConfigDict(env_prefix="VEKTORE_", extra="ignore", populate_by_name=True)

    # A validation_alias bypasses env_prefix, so both names are spelled in full. This keeps
    # VEKTORE_DATA (used by the Dockerfile, compose, README and demo) working alongside
    # the prefix-derived VEKTORE_DATA_DIR.
    data_dir: Path = Field(
        default=Path("data"),
        validation_alias=AliasChoices("VEKTORE_DATA_DIR", "VEKTORE_DATA"),
    )
    host: str = "127.0.0.1"
    port: int = 8000
    allowed_hosts: Annotated[list[str], NoDecode] = ["localhost", "127.0.0.1"]
    max_upload_bytes: int = 100 * 1024 * 1024
    rules_dir: Path | None = None

    @field_validator("allowed_hosts", mode="before")
    @classmethod
    def split_comma_separated(cls, value: object) -> object:
        if isinstance(value, str):
            return [item.strip() for item in value.split(",") if item.strip()]
        return value


def get_settings() -> Settings:
    return Settings()

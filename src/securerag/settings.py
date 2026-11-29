"""Configuration from the environment (and an optional, gitignored .env)."""
from __future__ import annotations

import os
from dataclasses import replace
from pathlib import Path

from .answer import Answerer, AnthropicAnswerer, ExtractiveAnswerer
from .service import Config


def load_dotenv(path: str | Path = ".env") -> dict[str, str]:
    p = Path(path)
    if not p.is_file():
        return {}
    out = {}
    for line in p.read_text().splitlines():
        line = line.strip()
        if line and not line.startswith("#") and "=" in line:
            k, v = line.split("=", 1)
            out[k.strip()] = v.strip().strip("'\"")
    return out


def env() -> dict[str, str]:
    return {**load_dotenv(), **os.environ}


def config_from_env() -> Config:
    e = env()
    off = e.get("SECURERAG_GENERATION_DISABLED", "false").lower() in ("1", "true", "yes")
    return replace(Config(), generation_enabled=not off)


def answerer_from_env() -> Answerer:
    e = env()
    provider = (e.get("LLM_PROVIDER") or "extractive").lower()
    if provider == "extractive":
        return ExtractiveAnswerer()
    if provider == "anthropic":
        model = e.get("LLM_MODEL") or ""
        if not model or model.startswith("<"):
            raise ValueError("set LLM_MODEL in .env to use a real model")
        return AnthropicAnswerer(model)
    raise ValueError(f"unknown LLM_PROVIDER {provider!r}")

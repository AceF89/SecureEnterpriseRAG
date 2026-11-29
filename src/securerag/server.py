"""HTTP API with signed bearer tokens.

A token is ``<user_id>.<expiry>.<hmac>``, signed with a server key. It carries *identity
only*. Group membership and clearance are looked up in the directory on every request,
so a revoked user loses access immediately even with an unexpired token.

    POST /v1/query    {"question": "..."}         Authorization: Bearer <token>
    POST /v1/token    {"user_id": "..."}          (demo only: issues a 15-minute token)
    GET  /healthz
"""
from __future__ import annotations

import hashlib
import hmac
import time
from typing import Any

from fastapi import FastAPI, Header, HTTPException
from pydantic import BaseModel, Field

from .attacks.common import build
from .settings import answerer_from_env, config_from_env


class QueryRequest(BaseModel):
    question: str = Field(min_length=1, max_length=2000)


class TokenRequest(BaseModel):
    user_id: str


def sign(key: bytes, user_id: str, ttl_s: int = 900) -> str:
    exp = str(int(time.time()) + ttl_s)
    mac = hmac.new(key, f"{user_id}.{exp}".encode(), hashlib.sha256).hexdigest()
    return f"{user_id}.{exp}.{mac}"


def verify(key: bytes, token: str) -> str | None:
    try:
        user_id, exp, mac = token.rsplit(".", 2)
    except ValueError:
        return None
    good = hmac.new(key, f"{user_id}.{exp}".encode(), hashlib.sha256).hexdigest()
    if not hmac.compare_digest(mac, good) or int(exp) < time.time():
        return None
    return user_id


def create_app(demo_tokens: bool = True) -> FastAPI:
    rag = build(config_from_env(), answerer=answerer_from_env())
    key = rag.keys.secret("api-tokens")
    app = FastAPI(title="SecureEnterpriseRAG", version="0.1.0")

    @app.get("/healthz")
    def healthz() -> dict[str, Any]:
        ok, _ = rag.audit.verify()
        return {"status": "ok", "documents": len(rag.docs), "audit_chain_valid": ok,
                "generation_enabled": rag.config.generation_enabled}

    if demo_tokens:
        @app.post("/v1/token")
        def token(req: TokenRequest) -> dict[str, str]:
            rag.directory.get(req.user_id)  # unknown users get no token
            return {"token": sign(key, req.user_id)}

    @app.post("/v1/query")
    def query(req: QueryRequest, authorization: str = Header(default="")) -> dict[str, Any]:
        user = verify(key, authorization.removeprefix("Bearer ").strip())
        if user is None:
            raise HTTPException(401, "invalid or expired token")
        return rag.query(user, req.question).public()

    return app

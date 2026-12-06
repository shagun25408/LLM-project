"""Small, dependency-light JWT authentication helpers for CyberGuard AI."""

import base64
import hashlib
import hmac
import os
from datetime import datetime, timedelta, timezone

import jwt
from sqlalchemy import select
from sqlalchemy.orm import Session

from .models import UserModel
from .settings import settings


PBKDF2_ITERATIONS = 600_000


def hash_password(password: str) -> str:
    salt = os.urandom(16)
    password_hash = hashlib.pbkdf2_hmac(
        "sha256", password.encode("utf-8"), salt, PBKDF2_ITERATIONS
    )
    return "pbkdf2_sha256${}${}${}".format(
        PBKDF2_ITERATIONS,
        base64.b64encode(salt).decode("ascii"),
        base64.b64encode(password_hash).decode("ascii"),
    )


def verify_password(password: str, stored_value: str) -> bool:
    try:
        algorithm, iterations, salt_text, hash_text = stored_value.split("$", 3)
        if algorithm != "pbkdf2_sha256":
            return False
        calculated = hashlib.pbkdf2_hmac(
            "sha256",
            password.encode("utf-8"),
            base64.b64decode(salt_text),
            int(iterations),
        )
        return hmac.compare_digest(calculated, base64.b64decode(hash_text))
    except (ValueError, TypeError):
        return False


def create_access_token(user: UserModel) -> str:
    expires_at = datetime.now(timezone.utc) + timedelta(
        minutes=settings.jwt_expires_minutes
    )
    return jwt.encode(
        {
            "sub": str(user.id),
            "username": user.username,
            "role": user.role,
            "exp": expires_at,
        },
        settings.jwt_secret,
        algorithm="HS256",
    )


def decode_access_token(token: str) -> dict:
    return jwt.decode(token, settings.jwt_secret, algorithms=["HS256"])


def bootstrap_admin_user(database_session: Session) -> None:
    existing_user = database_session.scalar(
        select(UserModel).where(
            UserModel.username == settings.bootstrap_admin_username
        )
    )
    if existing_user is not None:
        return

    database_session.add(
        UserModel(
            username=settings.bootstrap_admin_username,
            password_hash=hash_password(settings.bootstrap_admin_password),
            role="ADMIN",
        )
    )
    database_session.commit()

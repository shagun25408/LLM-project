"""Operational logging and small in-memory abuse protection.

For a multi-instance production deployment, replace this limiter with a Redis
or API-gateway backed limiter.  It intentionally protects this free-tier
single-instance prototype without adding another paid service.
"""

import json
import logging
import time
from collections import defaultdict

from fastapi import Request
from starlette.middleware.base import BaseHTTPMiddleware
from starlette.responses import JSONResponse, Response


logger = logging.getLogger("cyberguard.request")


class OperationalMiddleware(BaseHTTPMiddleware):
    def __init__(self, app, requests_per_minute: int):
        super().__init__(app)
        self.requests_per_minute = requests_per_minute
        self.request_counts: dict[tuple[str, int], int] = defaultdict(int)

    async def dispatch(self, request: Request, call_next) -> Response:
        path = request.url.path
        client_ip = (
            request.headers.get("x-forwarded-for", "").split(",")[0].strip()
            or (request.client.host if request.client else "unknown")
        )
        minute_bucket = int(time.time() // 60)
        request_key = (client_ip, minute_bucket)

        if not path.startswith(("/docs", "/openapi.json", "/health")):
            self.request_counts[request_key] += 1
            if self.request_counts[request_key] > self.requests_per_minute:
                return JSONResponse(
                    status_code=429,
                    content={"detail": "Rate limit exceeded. Please retry in a minute."},
                )

        started_at = time.perf_counter()
        response = await call_next(request)
        logger.info(
            json.dumps(
                {
                    "event": "http_request",
                    "method": request.method,
                    "path": path,
                    "status_code": response.status_code,
                    "duration_ms": round((time.perf_counter() - started_at) * 1000, 1),
                    "client_ip": client_ip,
                }
            )
        )
        return response

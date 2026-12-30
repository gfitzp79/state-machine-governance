"""Swagger UI at /api/docs, served from this package. Development only.

FastAPI's built-in page loads Swagger UI from a CDN and starts it with an
inline script. nginx sends the application's Content-Security-Policy on every
response, `script-src 'self'` included, so that page was blank. Serving the
assets from here, with the start-up script in a file, satisfies the policy
instead of loosening it, and works without internet access.

static/vendor/ is copied unmodified from the npm package swagger-ui-dist
5.36.0 (Apache-2.0). To upgrade, replace the files with the same ones from a
newer release (`npm pack swagger-ui-dist@<version>`) and update this line.
"""

from __future__ import annotations

from pathlib import Path

from fastapi import FastAPI
from fastapi.responses import FileResponse
from fastapi.staticfiles import StaticFiles

STATIC = Path(__file__).parent / "static"


def mount(app: FastAPI) -> None:
    @app.get("/api/docs", include_in_schema=False)
    def api_docs() -> FileResponse:
        return FileResponse(STATIC / "index.html")

    app.mount("/api/docs/assets", StaticFiles(directory=STATIC), name="api-docs-assets")

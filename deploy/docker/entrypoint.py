"""Encode Compose database fields before handing control to the supervisor."""

import os
import sys
from urllib.parse import quote


def main():
    if not os.environ.get("LANSU_PG_DSN", "").strip() and os.environ.get("POSTGRES_HOST"):
        user = quote(os.environ.get("POSTGRES_USER", "lansu"), safe="")
        password = quote(os.environ["POSTGRES_PASSWORD"], safe="")
        database = quote(os.environ.get("POSTGRES_DB", "lansu"), safe="")
        host = os.environ["POSTGRES_HOST"]
        if ":" in host and not host.startswith("["):
            host = "[" + host + "]"
        port = int(os.environ.get("POSTGRES_PORT", "5432"))
        os.environ["LANSU_PG_DSN"] = (
            f"postgres://{user}:{password}@{host}:{port}/{database}?sslmode=disable"
        )
    os.execv("/app/start.sh", ["/app/start.sh", *sys.argv[1:]])


if __name__ == "__main__":
    main()

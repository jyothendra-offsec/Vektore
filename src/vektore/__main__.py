"""Run the server: python -m vektore."""

import uvicorn

from vektore.config import get_settings


def main() -> None:
    settings = get_settings()
    uvicorn.run("vektore.app:app", host=settings.host, port=settings.port)


if __name__ == "__main__":
    main()

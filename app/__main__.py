"""``python -m app`` entrypoint for the ECB tracker service."""

from .server import main

if __name__ == "__main__":
    raise SystemExit(main())

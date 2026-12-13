"""Entry point for ``python -m pulseops`` (ARCHITECTURE §5)."""

from pulseops.cli.main import app

if __name__ == "__main__":
    app(prog_name="pulseops")

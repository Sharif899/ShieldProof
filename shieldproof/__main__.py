"""Allow running ShieldProof with python -m shieldproof."""

from .cli import main

if __name__ == "__main__":
    raise SystemExit(main())

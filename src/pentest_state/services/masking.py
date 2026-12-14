"""Secrets are masked wherever they are rendered. Revealing one is a separate, audited action."""

MASK = "••••••••"


def mask_secret(secret: str | None) -> str | None:
    """A fixed-length mask: it reveals neither the length nor any character of the secret."""
    if not secret:
        return None
    return MASK

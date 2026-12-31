"""Public constructor."""

from labkit.game import VaultGame


def create_game(exercise="fast-kdf", random_bytes=None):
    """Create one fresh game: you hold a copy of the vault provider's database."""
    return VaultGame(exercise) if random_bytes is None else VaultGame(exercise, random_bytes)


__all__ = ["create_game"]

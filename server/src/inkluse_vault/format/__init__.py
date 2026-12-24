"""
The checks spec/format.md gives the vault, as pure functions over bytes.

Nothing here reads a database, a file or the clock: every function takes the
bytes and the state it judges and returns a result or raises Refused. The HTTP
layer loads state, calls these, and stores what they accept, so the same
functions can be fed the specification's test vectors directly.
"""

from __future__ import annotations


class Refused(Exception):
    """
    Input the vault does not accept.

    Attributes:
        code: A stable machine-readable reason (the API's `error` field)
        status: The HTTP status the API answers with
        detail: A human-readable explanation
    """

    def __init__(self, code: str, detail: str = "", status: int = 422) -> None:
        super().__init__(f"{code}: {detail}" if detail else code)
        self.code = code
        self.status = status
        self.detail = detail


def storage_full() -> Refused:
    """The answer to a write the vault's own storage has no room for: 507 storage_full."""
    return Refused("storage_full", "the vault's storage is full", 507)

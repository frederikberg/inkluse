"""Reading a request body under a size limit."""

from __future__ import annotations

from pathlib import Path

from fastapi import Request

from inkluse_vault.blobs import writing
from inkluse_vault.format import Refused


async def read_body(request: Request, limit: int) -> bytes:
    """
    The request body, refused before it is read past `limit` bytes.

    Raises:
        Refused: 413 body_too_large
    """
    declared = request.headers.get("content-length")
    if declared is not None and declared.isdigit() and int(declared) > limit:
        raise Refused("body_too_large", f"the limit is {limit} bytes", 413)
    parts: list[bytes] = []
    size = 0
    async for piece in request.stream():
        size += len(piece)
        if size > limit:
            raise Refused("body_too_large", f"the limit is {limit} bytes", 413)
        parts.append(piece)
    return b"".join(parts)


async def save_body(request: Request, path: Path, limit: int) -> int:
    """
    Write the request body to a new file, refused before it is read past `limit` bytes.

    Returns:
        The number of bytes written

    Raises:
        Refused: 413 body_too_large, 507 storage_full (the partial file is removed)
    """
    declared = request.headers.get("content-length")
    if declared is not None and declared.isdigit() and int(declared) > limit:
        raise Refused("body_too_large", f"the limit is {limit} bytes", 413)
    size = 0
    with writing(path), path.open("xb") as file:
        async for piece in request.stream():
            size += len(piece)
            if size > limit:
                raise Refused("body_too_large", f"the limit is {limit} bytes", 413)
            file.write(piece)
    return size

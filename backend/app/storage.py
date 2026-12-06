"""Private document storage, upload validation, and View-only safe rendering."""

from __future__ import annotations

import hashlib
import io
import os
import re
import uuid
from pathlib import Path

import pymupdf as fitz
from fastapi import HTTPException, status
from PIL import Image, ImageDraw, ImageFont, ImageOps

from app.config import settings

# Strict allowlist: never allow active web content (.html, .svg, .js) or executables
ALLOWED_EXTENSIONS = {
    ".pdf": "application/pdf",
    ".png": "image/png",
    ".jpg": "image/jpeg",
    ".jpeg": "image/jpeg",
    ".txt": "text/plain",
    ".csv": "text/csv",
    ".md": "text/markdown",
}

TEXT_MIMES = {"text/plain", "text/csv", "text/markdown"}


def sanitize_display_filename(raw_name: str) -> str:
    """Strip directory components and dangerous characters from user-supplied filename."""
    basename = os.path.basename(raw_name or "document")
    cleaned = re.sub(r"[^A-Za-z0-9._ -]", "_", basename).strip(" .")
    return cleaned[:200] or "document"


def _detect_magic_mime(ext: str, content: bytes) -> str:
    """Verify actual file bytes match the claimed extension (prevents MIME spoofing)."""
    if ext == ".pdf":
        if not content.startswith(b"%PDF-"):
            raise HTTPException(
                status_code=status.HTTP_400_BAD_REQUEST,
                detail="Invalid PDF signature: file bytes do not match .pdf extension.",
            )
        return "application/pdf"

    if ext == ".png":
        if not content.startswith(b"\x89PNG\r\n\x1a\n"):
            raise HTTPException(
                status_code=status.HTTP_400_BAD_REQUEST,
                detail="Invalid PNG signature: file bytes do not match .png extension.",
            )
        return "image/png"

    if ext in {".jpg", ".jpeg"}:
        if not content.startswith(b"\xff\xd8\xff"):
            raise HTTPException(
                status_code=status.HTTP_400_BAD_REQUEST,
                detail="Invalid JPEG signature: file bytes do not match image extension.",
            )
        return "image/jpeg"

    if ext in {".txt", ".csv", ".md"}:
        # Reject binary blobs disguised as text
        if b"\x00" in content[:4096]:
            raise HTTPException(
                status_code=status.HTTP_400_BAD_REQUEST,
                detail="Binary content rejected for text document extension.",
            )
        try:
            content.decode("utf-8")
        except UnicodeDecodeError as exc:
            raise HTTPException(
                status_code=status.HTTP_400_BAD_REQUEST,
                detail="Text documents must be valid UTF-8.",
            ) from exc
        return ALLOWED_EXTENSIONS[ext]

    raise HTTPException(
        status_code=status.HTTP_400_BAD_REQUEST,
        detail="Unsupported file type.",
    )


def validate_and_store_upload(
    *,
    original_filename: str,
    content: bytes,
) -> tuple[str, str, str, str, int, int]:
    """Validate uploaded bytes, compute SHA-256, determine page count, store privately.

    Returns:
        (safe_filename, mime_type, storage_key, sha256_hex, size_bytes, page_count)
    """
    if not content:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Uploaded file is empty.",
        )

    if len(content) > settings.max_upload_bytes:
        max_mb = settings.max_upload_bytes // (1024 * 1024)
        raise HTTPException(
            status_code=status.HTTP_413_REQUEST_ENTITY_TOO_LARGE,
            detail=f"File exceeds maximum allowed size of {max_mb} MB.",
        )

    safe_filename = sanitize_display_filename(original_filename)
    ext = Path(safe_filename).suffix.lower()
    if ext not in ALLOWED_EXTENSIONS:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail=f"File extension '{ext or '(none)'}' is not permitted. Allowed: PDF, PNG, JPG, TXT, CSV, MD.",
        )

    verified_mime = _detect_magic_mime(ext, content)
    page_count = 1

    if verified_mime == "application/pdf":
        try:
            with fitz.open(stream=content, filetype="pdf") as pdf_doc:
                page_count = max(1, pdf_doc.page_count)
        except Exception as exc:
            raise HTTPException(
                status_code=status.HTTP_400_BAD_REQUEST,
                detail="Corrupted or unreadable PDF document.",
            ) from exc
    elif verified_mime in {"image/png", "image/jpeg"}:
        try:
            with Image.open(io.BytesIO(content)) as img:
                img.verify()
        except Exception as exc:
            raise HTTPException(
                status_code=status.HTTP_400_BAD_REQUEST,
                detail="Corrupted or unreadable image file.",
            ) from exc
    elif verified_mime in TEXT_MIMES:
        text_str = content.decode("utf-8")
        lines = text_str.splitlines() or [""]
        lines_per_page = 60
        page_count = max(1, (len(lines) + lines_per_page - 1) // lines_per_page)

    sha256_hex = hashlib.sha256(content).hexdigest()
    storage_key = f"{uuid.uuid4()}.blob"
    dest_path = _resolve_safe_path(storage_key)

    # Atomic write via temp file then replace
    tmp_path = dest_path.with_suffix(".tmp")
    tmp_path.write_bytes(content)
    tmp_path.replace(dest_path)

    return safe_filename, verified_mime, storage_key, sha256_hex, len(content), page_count


def _resolve_safe_path(storage_key: str) -> Path:
    """Resolve storage_key strictly inside STORAGE_ROOT (prevents path traversal)."""
    candidate = (settings.storage_root / storage_key).resolve()
    if settings.storage_root not in candidate.parents:
        raise HTTPException(
            status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
            detail="Invalid storage reference.",
        )
    return candidate


def read_private_bytes(storage_key: str) -> bytes:
    """Read raw file bytes from private storage."""
    path = _resolve_safe_path(storage_key)
    if not path.is_file():
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="Document payload missing from private storage.",
        )
    return path.read_bytes()


def compute_stored_sha256(storage_key: str) -> str | None:
    """Recompute SHA-256 of the file currently stored on disk."""
    path = _resolve_safe_path(storage_key)
    if not path.is_file():
        return None
    h = hashlib.sha256()
    with path.open("rb") as f:
        while chunk := f.read(65536):
            h.update(chunk)
    return h.hexdigest()


def shred_private_blob(storage_key: str) -> None:
    """Delete private file from disk when a document is deleted."""
    path = _resolve_safe_path(storage_key)
    if path.is_file():
        path.unlink(missing_ok=True)


def _apply_watermark(image: Image.Image, watermark_text: str) -> bytes:
    """Stamp a subtle diagonal semi-transparent viewer watermark and export fresh PNG."""
    base = ImageOps.exif_transpose(image).convert("RGBA")
    # Constrain max preview dimension for memory safety
    base.thumbnail((1600, 2200), Image.Resampling.LANCZOS)

    overlay = Image.new("RGBA", base.size, (255, 255, 255, 0))
    draw = ImageDraw.Draw(overlay)
    font = ImageFont.load_default()

    w, h = base.size
    step_x = max(260, w // 2)
    step_y = max(160, h // 4)
    for y in range(40, h, step_y):
        for x in range(20, w, step_x):
            draw.text((x, y), watermark_text, fill=(148, 163, 184, 95), font=font)

    combined = Image.alpha_composite(base, overlay).convert("RGB")
    out = io.BytesIO()
    combined.save(out, format="PNG", optimize=True)
    return out.getvalue()


def render_preview_page_png(
    *,
    storage_key: str,
    mime_type: str,
    page_number: int,
    watermark_text: str,
) -> bytes:
    """Render a sanitized, watermarked PNG preview for PDF or image documents."""
    raw = read_private_bytes(storage_key)

    if mime_type == "application/pdf":
        with fitz.open(stream=raw, filetype="pdf") as pdf_doc:
            if page_number < 1 or page_number > pdf_doc.page_count:
                raise HTTPException(
                    status_code=status.HTTP_404_NOT_FOUND,
                    detail="Requested page out of range.",
                )
            page = pdf_doc.load_page(page_number - 1)
            pix = page.get_pixmap(dpi=144, alpha=False)
            img = Image.frombytes("RGB", [pix.width, pix.height], pix.samples)
            return _apply_watermark(img, watermark_text)

    if mime_type in {"image/png", "image/jpeg"}:
        if page_number != 1:
            raise HTTPException(
                status_code=status.HTTP_404_NOT_FOUND,
                detail="Requested page out of range.",
            )
        with Image.open(io.BytesIO(raw)) as img:
            return _apply_watermark(img, watermark_text)

    raise HTTPException(
        status_code=status.HTTP_400_BAD_REQUEST,
        detail="Binary page rendering is only supported for PDF and image files.",
    )


def render_preview_text_page(
    *,
    storage_key: str,
    mime_type: str,
    page_number: int,
) -> tuple[str, int]:
    """Return a bounded UTF-8 text slice for text-based confidential documents."""
    if mime_type not in TEXT_MIMES:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Text preview is only supported for text documents.",
        )

    raw = read_private_bytes(storage_key)
    lines = raw.decode("utf-8", errors="replace").splitlines() or [""]
    lines_per_page = 60
    total_pages = max(1, (len(lines) + lines_per_page - 1) // lines_per_page)

    if page_number < 1 or page_number > total_pages:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="Requested page out of range.",
        )

    start = (page_number - 1) * lines_per_page
    end = start + lines_per_page
    return "\n".join(lines[start:end]), total_pages

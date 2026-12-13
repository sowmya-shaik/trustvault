"""AES-256-GCM private document storage, upload validation, and View-only safe rendering."""

from __future__ import annotations

import hashlib
import io
import os
import re
import uuid
import xml.etree.ElementTree as ET
import zipfile
from pathlib import Path

import pymupdf as fitz
from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from fastapi import HTTPException, status
from PIL import Image, ImageDraw, ImageFont, ImageOps
from sqlalchemy import delete, select
from sqlalchemy.orm import Session

from app.config import settings
from app.models import DocumentBlob

DOCX_MIME = "application/vnd.openxmlformats-officedocument.wordprocessingml.document"

# Strict allowlist: never allow active web content (.html, .svg, .js) or executables
ALLOWED_EXTENSIONS = {
    ".pdf": "application/pdf",
    ".png": "image/png",
    ".jpg": "image/jpeg",
    ".jpeg": "image/jpeg",
    ".txt": "text/plain",
    ".csv": "text/csv",
    ".md": "text/markdown",
    ".docx": DOCX_MIME,
}

TEXT_MIMES = {"text/plain", "text/csv", "text/markdown"}
PREVIEW_TEXT_MIMES = TEXT_MIMES | {DOCX_MIME}

_ENC_HEADER = b"TVENV1"
_MAX_DOCX_XML_BYTES = 20 * 1024 * 1024


def _derive_kek() -> bytes:
    """Derive 256-bit Key Encryption Key (KEK) from FILE_ENCRYPTION_KEY."""
    return hashlib.sha256(settings.file_encryption_key.encode("utf-8")).digest()


def _encrypt_blob(plaintext: bytes) -> bytes:
    """Envelope-encrypt file with a unique per-file DEK wrapped by the master KEK."""
    dek = os.urandom(32)
    wrap_nonce = os.urandom(12)
    wrapped_dek = AESGCM(_derive_kek()).encrypt(wrap_nonce, dek, _ENC_HEADER)  # 32 + 16 = 48 bytes

    file_nonce = os.urandom(12)
    ciphertext = AESGCM(dek).encrypt(file_nonce, plaintext, _ENC_HEADER)
    return _ENC_HEADER + wrap_nonce + wrapped_dek + file_nonce + ciphertext


def _decrypt_blob(stored: bytes) -> bytes:
    header_len = len(_ENC_HEADER)
    min_len = header_len + 12 + 48 + 12 + 16
    if not stored.startswith(_ENC_HEADER) or len(stored) < min_len:
        raise ValueError("Invalid encrypted envelope.")
    pos = header_len
    wrap_nonce = stored[pos : pos + 12]
    pos += 12
    wrapped_dek = stored[pos : pos + 48]
    pos += 48
    file_nonce = stored[pos : pos + 12]
    pos += 12
    ciphertext = stored[pos:]

    dek = AESGCM(_derive_kek()).decrypt(wrap_nonce, wrapped_dek, _ENC_HEADER)
    return AESGCM(dek).decrypt(file_nonce, ciphertext, _ENC_HEADER)


def sanitize_display_filename(raw_name: str) -> str:
    """Strip directory components and dangerous characters from user-supplied filename."""
    basename = os.path.basename(raw_name or "document")
    cleaned = re.sub(r"[^A-Za-z0-9._ -]", "_", basename).strip(" .")
    return cleaned[:200] or "document"


def _extract_docx_lines(content: bytes) -> list[str]:
    """Safely validate ZIP structure and extract text paragraphs from word/document.xml."""
    if not content.startswith(b"PK\x03\x04"):
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Invalid DOCX signature: file bytes do not match .docx ZIP container.",
        )
    try:
        with zipfile.ZipFile(io.BytesIO(content)) as zf:
            if "word/document.xml" not in zf.namelist():
                raise HTTPException(
                    status_code=status.HTTP_400_BAD_REQUEST,
                    detail="Invalid DOCX package: missing word/document.xml.",
                )
            info = zf.getinfo("word/document.xml")
            if info.file_size > _MAX_DOCX_XML_BYTES:
                raise HTTPException(
                    status_code=status.HTTP_400_BAD_REQUEST,
                    detail="DOCX XML content exceeds safe decompression limit.",
                )
            xml_bytes = zf.read("word/document.xml")
    except HTTPException:
        raise
    except Exception as exc:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Corrupted or unreadable DOCX archive.",
        ) from exc

    # Guard against DTD/XXE entity expansion
    upper_head = xml_bytes[:4096].upper()
    if b"<!DOCTYPE" in upper_head or b"<!ENTITY" in upper_head:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Unsafe XML declarations rejected inside DOCX.",
        )

    try:
        root = ET.fromstring(xml_bytes)
    except ET.ParseError as exc:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Malformed XML inside DOCX document.",
        ) from exc

    lines: list[str] = []
    for para in root.iter():
        if para.tag.endswith("}p") or para.tag == "p":
            texts = [t.text for t in para.iter() if (t.tag.endswith("}t") or t.tag == "t") and t.text]
            joined = "".join(texts).strip()
            if joined:
                lines.append(joined)
    return lines or ["(Empty DOCX document)"]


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

    if ext == ".docx":
        _extract_docx_lines(content)
        return DOCX_MIME

    if ext in {".txt", ".csv", ".md"}:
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


def _should_use_db_storage(db: Session | None) -> bool:
    if db is None:
        return False
    if settings.storage_backend == "database":
        return True
    if settings.storage_backend == "filesystem":
        return False
    return db.get_bind().dialect.name == "postgresql"


def validate_and_store_upload(
    *,
    original_filename: str,
    content: bytes,
    db: Session | None = None,
) -> tuple[str, str, str, str, int, int]:
    """Validate uploaded bytes, compute SHA-256, encrypt via AES-256-GCM, and store privately."""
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
            detail=f"File extension '{ext or '(none)'}' is not permitted. Allowed: PDF, PNG, JPG, TXT, CSV, MD, DOCX.",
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
    elif verified_mime == DOCX_MIME:
        lines = _extract_docx_lines(content)
        lines_per_page = 40
        page_count = max(1, (len(lines) + lines_per_page - 1) // lines_per_page)
    elif verified_mime in TEXT_MIMES:
        text_str = content.decode("utf-8")
        lines = text_str.splitlines() or [""]
        lines_per_page = 60
        page_count = max(1, (len(lines) + lines_per_page - 1) // lines_per_page)

    sha256_hex = hashlib.sha256(content).hexdigest()
    storage_key = f"{uuid.uuid4()}.blob"
    encrypted_payload = _encrypt_blob(content)

    if _should_use_db_storage(db):
        assert db is not None
        db.add(DocumentBlob(storage_key=storage_key, encrypted_payload=encrypted_payload))
        db.flush()
    else:
        dest_path = _resolve_safe_path(storage_key)
        tmp_path = dest_path.with_suffix(".tmp")
        tmp_path.write_bytes(encrypted_payload)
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


def _load_encrypted_payload(storage_key: str, db: Session | None = None) -> bytes | None:
    if db is not None:
        blob = db.execute(
            select(DocumentBlob).where(DocumentBlob.storage_key == storage_key)
        ).scalar_one_or_none()
        if blob is not None:
            return bytes(blob.encrypted_payload)
    path = _resolve_safe_path(storage_key)
    if path.is_file():
        return path.read_bytes()
    return None


def read_private_bytes(storage_key: str, db: Session | None = None) -> bytes:
    """Read and AES-256-GCM decrypt private file bytes."""
    stored = _load_encrypted_payload(storage_key, db=db)
    if stored is None:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="Document payload missing from private storage.",
        )
    try:
        return _decrypt_blob(stored)
    except (InvalidTag, ValueError) as exc:
        raise HTTPException(
            status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
            detail="Encrypted storage integrity check failed.",
        ) from exc


def compute_stored_sha256(storage_key: str, db: Session | None = None) -> str | None:
    """Decrypt stored blob and recompute SHA-256 checksum (returns None if missing or tampered)."""
    stored = _load_encrypted_payload(storage_key, db=db)
    if stored is None:
        return None
    try:
        plaintext = _decrypt_blob(stored)
    except (InvalidTag, ValueError):
        return None
    return hashlib.sha256(plaintext).hexdigest()


def shred_private_blob(storage_key: str, db: Session | None = None) -> None:
    """Delete encrypted private payload from database and/or disk."""
    if db is not None:
        db.execute(delete(DocumentBlob).where(DocumentBlob.storage_key == storage_key))
    path = _resolve_safe_path(storage_key)
    if path.is_file():
        path.unlink(missing_ok=True)


def _apply_watermark(image: Image.Image, watermark_text: str) -> bytes:
    """Stamp a subtle diagonal semi-transparent viewer watermark and export fresh PNG."""
    base = ImageOps.exif_transpose(image).convert("RGBA")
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
    db: Session | None = None,
) -> bytes:
    """Render a sanitized, watermarked PNG preview for PDF or image documents."""
    raw = read_private_bytes(storage_key, db=db)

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
    db: Session | None = None,
) -> tuple[str, int]:
    """Return a bounded UTF-8 text slice for text or DOCX documents."""
    if mime_type not in PREVIEW_TEXT_MIMES:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Text preview is only supported for text and DOCX documents.",
        )

    raw = read_private_bytes(storage_key, db=db)
    if mime_type == DOCX_MIME:
        lines = _extract_docx_lines(raw)
        lines_per_page = 40
    else:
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

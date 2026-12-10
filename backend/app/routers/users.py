"""Authenticated user lookup for document sharing."""

from __future__ import annotations

from fastapi import APIRouter, Depends, Query
from sqlalchemy import select
from sqlalchemy.orm import Session

from app.database import get_db
from app.dependencies import get_current_user
from app.models import User
from app.schemas import UserSearchItem

router = APIRouter(prefix="/api/users", tags=["users"])


@router.get("/search", response_model=list[UserSearchItem])
def search_users(
    q: str = Query(min_length=2, max_length=100),
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
) -> list[UserSearchItem]:
    term = f"%{q.strip().lower()}%"
    rows = (
        db.execute(
            select(User)
            .where(
                User.is_active.is_(True),
                User.id != current_user.id,
                (User.email.ilike(term)) | (User.full_name.ilike(term)),
            )
            .order_by(User.email.asc())
            .limit(10)
        )
        .scalars()
        .all()
    )
    return [
        UserSearchItem(
            id=u.id,
            email=u.email,
            full_name=u.full_name,
            email_verified=bool(u.email_verified),
        )
        for u in rows
    ]

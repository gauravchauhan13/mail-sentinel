"""Scope all web data queries to the signed-in Google mailbox."""

from typing import Annotated, Any

from fastapi import Depends
from sqlalchemy import event, select
from sqlalchemy.orm import Session, with_loader_criteria

from app.core.auth import SessionData, get_current_user
from app.core.errors import AuthenticationError, SecurityError
from app.db.models import ApprovalItem, Email, EmailClassification, Job, OAuthAccount, Task
from app.db.session import get_db as raw_db


def get_db(
    user: Annotated[SessionData, Depends(get_current_user)], db: Annotated[Session, Depends(raw_db)]
) -> Session:
    aid = user.account_id
    if not aid:
        return db
    owned = (Email, Task, ApprovalItem, Job)
    options = [
        with_loader_criteria(OAuthAccount, OAuthAccount.id == aid, include_aliases=True),
        with_loader_criteria(
            EmailClassification,
            EmailClassification.email_id.in_(
                select(Email.id).where(Email.account_id == aid).correlate(None)
            ),
            include_aliases=True,
        ),
        *(
            with_loader_criteria(model, model.account_id == aid, include_aliases=True)
            for model in owned
        ),
    ]

    @event.listens_for(db, "do_orm_execute")
    def scope(state: Any) -> None:
        if state.is_select or state.is_update or state.is_delete:
            state.statement = state.statement.options(*options)

    @event.listens_for(db, "before_flush")
    def check_writes(session: Session, *args: Any) -> None:
        for obj in session.new | session.dirty | session.deleted:
            if isinstance(obj, owned) and getattr(obj, "account_id", None) != aid:
                raise SecurityError("Account mismatch", code="wrong_account")

    account = db.get(OAuthAccount, aid)
    if not account or not account.google_subject:
        raise AuthenticationError("Sign in again", code="invalid_session")
    return db

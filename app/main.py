"""FastAPI web UI and API for Quarantix (localhost-only, authenticated)."""

from __future__ import annotations

from collections.abc import Iterator
from pathlib import Path

from fastapi import Depends, FastAPI, File, Form, HTTPException, Request, UploadFile, status
from fastapi.responses import HTMLResponse, JSONResponse, RedirectResponse, Response
from fastapi.templating import Jinja2Templates
from sqlalchemy.orm import Session

from app.auth import (
    CSRF_COOKIE_NAME,
    SESSION_COOKIE_NAME,
    bootstrap_admin_user,
    create_session_token,
    generate_csrf_token,
    get_current_user,
    verify_csrf_token,
    verify_password,
)
from core.audit import append_audit, verify_chain
from core.cases import (
    attach_apk_to_case,
    create_case,
    get_case,
    get_case_findings,
    get_case_stages,
    list_audit_entries,
    list_cases,
)
from core.config import Settings
from core.db import build_engine, build_session_factory, init_db
from core.intake import IntakeValidationError
from core.logging import configure_logging
from core.models import User
from core.pipeline import run_pipeline

TEMPLATES_DIR = Path(__file__).resolve().parent / "templates"


def create_app(settings: Settings | None = None) -> FastAPI:
    """Create and configure the Quarantix FastAPI application."""
    cfg = settings or Settings()
    cfg.assert_runtime_secrets()
    configure_logging(cfg.log_level)

    engine = build_engine(cfg.database_url)
    init_db(engine)
    session_factory = build_session_factory(engine)
    with session_factory() as db:
        bootstrap_admin_user(db, cfg)

    templates = Jinja2Templates(directory=str(TEMPLATES_DIR))
    templates.env.autoescape = True

    app = FastAPI(title="Quarantix", docs_url=None, redoc_url=None, openapi_url=None)
    app.state.settings = cfg
    app.state.engine = engine
    app.state.session_factory = session_factory
    app.state.templates = templates

    def get_db() -> Iterator[Session]:
        with session_factory() as session:
            yield session

    def require_user(
        request: Request,
        db: Session = Depends(get_db),  # noqa: B008
    ) -> User:
        user = get_current_user(request, db, cfg)
        if user is None:
            raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Auth required")
        return user

    def _csrf_for(request: Request) -> tuple[str, bool]:
        existing = request.cookies.get(CSRF_COOKIE_NAME)
        if existing:
            return existing, False
        return generate_csrf_token(), True

    def _set_csrf_cookie(response: Response, token: str) -> None:
        response.set_cookie(
            key=CSRF_COOKIE_NAME,
            value=token,
            httponly=True,
            samesite="strict",
            secure=cfg.session_cookie_secure,
            max_age=cfg.session_ttl_seconds,
        )

    @app.get("/health")
    def health() -> dict[str, str]:
        return {"status": "ok"}

    @app.get("/", response_class=HTMLResponse)
    def root(request: Request, db: Session = Depends(get_db)) -> Response:  # noqa: B008
        if get_current_user(request, db, cfg) is not None:
            return RedirectResponse(url="/cases", status_code=status.HTTP_303_SEE_OTHER)
        return RedirectResponse(url="/login", status_code=status.HTTP_303_SEE_OTHER)

    @app.get("/login", response_class=HTMLResponse)
    def login_page(request: Request) -> Response:
        csrf_token, is_new = _csrf_for(request)
        resp = templates.TemplateResponse(
            request=request,
            name="login.html",
            context={"csrf_token": csrf_token, "error": None, "user": None},
        )
        if is_new:
            _set_csrf_cookie(resp, csrf_token)
        return resp

    @app.post("/login", response_class=HTMLResponse)
    def login_submit(
        request: Request,
        username: str = Form(...),
        password: str = Form(...),
        csrf_token: str = Form(...),
        db: Session = Depends(get_db),  # noqa: B008
    ) -> Response:
        if not verify_csrf_token(request, csrf_token):
            raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail="Invalid CSRF token")

        from sqlalchemy import select

        user = db.execute(
            select(User).where(User.username == username.strip())
        ).scalar_one_or_none()
        if user is None or not user.is_active or not verify_password(user.password_hash, password):
            append_audit(
                db,
                actor=username.strip() or "unknown",
                action="login_failed",
                payload={"reason": "invalid_credentials"},
            )
            db.commit()
            new_csrf, is_new = _csrf_for(request)
            resp = templates.TemplateResponse(
                request=request,
                name="login.html",
                context={
                    "csrf_token": new_csrf,
                    "error": "Invalid username or password.",
                    "user": None,
                },
                status_code=status.HTTP_401_UNAUTHORIZED,
            )
            if is_new:
                _set_csrf_cookie(resp, new_csrf)
            return resp

        append_audit(db, actor=user.username, action="login_success", payload={})
        db.commit()

        session_token = create_session_token(user.username, cfg.secret_key)
        fresh_csrf = generate_csrf_token()
        resp = RedirectResponse(url="/cases", status_code=status.HTTP_303_SEE_OTHER)
        resp.set_cookie(
            key=SESSION_COOKIE_NAME,
            value=session_token,
            httponly=True,
            samesite="strict",
            secure=cfg.session_cookie_secure,
            max_age=cfg.session_ttl_seconds,
        )
        _set_csrf_cookie(resp, fresh_csrf)
        return resp

    @app.post("/logout")
    def logout(
        request: Request,
        csrf_token: str = Form(...),
        db: Session = Depends(get_db),  # noqa: B008
    ) -> Response:
        if not verify_csrf_token(request, csrf_token):
            raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail="Invalid CSRF token")
        user = get_current_user(request, db, cfg)
        if user is not None:
            append_audit(db, actor=user.username, action="logout", payload={})
            db.commit()
        resp = RedirectResponse(url="/login", status_code=status.HTTP_303_SEE_OTHER)
        resp.delete_cookie(SESSION_COOKIE_NAME)
        return resp

    @app.get("/cases", response_class=HTMLResponse)
    def cases_page(
        request: Request,
        db: Session = Depends(get_db),  # noqa: B008
    ) -> Response:
        user = get_current_user(request, db, cfg)
        if user is None:
            return RedirectResponse(url="/login", status_code=status.HTTP_303_SEE_OTHER)
        csrf_token, is_new = _csrf_for(request)
        resp = templates.TemplateResponse(
            request=request,
            name="cases.html",
            context={
                "user": user,
                "cases": list_cases(db),
                "csrf_token": csrf_token,
                "error": None,
            },
        )
        if is_new:
            _set_csrf_cookie(resp, csrf_token)
        return resp

    @app.post("/cases", response_class=HTMLResponse)
    def create_case_submit(
        request: Request,
        name: str = Form(...),
        notes: str = Form(""),
        csrf_token: str = Form(...),
        db: Session = Depends(get_db),  # noqa: B008
    ) -> Response:
        user = get_current_user(request, db, cfg)
        if user is None:
            raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Auth required")
        if not verify_csrf_token(request, csrf_token):
            raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail="Invalid CSRF token")

        try:
            case = create_case(db, name=name, notes=notes, actor=user.username)
            db.commit()
        except ValueError as exc:
            db.rollback()
            return templates.TemplateResponse(
                request=request,
                name="cases.html",
                context={
                    "user": user,
                    "cases": list_cases(db),
                    "csrf_token": csrf_token,
                    "error": str(exc),
                },
                status_code=status.HTTP_400_BAD_REQUEST,
            )

        return RedirectResponse(url=f"/cases/{case.id}", status_code=status.HTTP_303_SEE_OTHER)

    @app.get("/cases/{case_id}", response_class=HTMLResponse)
    def case_detail_page(
        case_id: str,
        request: Request,
        db: Session = Depends(get_db),  # noqa: B008
    ) -> Response:
        user = get_current_user(request, db, cfg)
        if user is None:
            return RedirectResponse(url="/login", status_code=status.HTTP_303_SEE_OTHER)
        case = get_case(db, case_id)
        if case is None:
            raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Case not found")
        csrf_token, is_new = _csrf_for(request)
        resp = templates.TemplateResponse(
            request=request,
            name="case_detail.html",
            context={
                "user": user,
                "case": case,
                "stages": get_case_stages(db, case.id),
                "findings": get_case_findings(db, case.id),
                "csrf_token": csrf_token,
                "error": None,
            },
        )
        if is_new:
            _set_csrf_cookie(resp, csrf_token)
        return resp

    @app.post("/cases/{case_id}/upload", response_class=HTMLResponse)
    async def upload_apk(
        case_id: str,
        request: Request,
        apk_file: UploadFile = File(...),  # noqa: B008
        csrf_token: str = Form(...),
        db: Session = Depends(get_db),  # noqa: B008
    ) -> Response:
        user = get_current_user(request, db, cfg)
        if user is None:
            raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Auth required")
        if not verify_csrf_token(request, csrf_token):
            raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail="Invalid CSRF token")

        case = get_case(db, case_id)
        if case is None:
            raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Case not found")

        raw_bytes = await apk_file.read(cfg.max_upload_bytes + 1)
        try:
            attach_apk_to_case(
                db,
                case_id=case.id,
                raw_filename=apk_file.filename,
                data=raw_bytes,
                actor=user.username,
                settings=cfg,
            )
            db.commit()
        except IntakeValidationError as exc:
            db.commit()
            return templates.TemplateResponse(
                request=request,
                name="case_detail.html",
                context={
                    "user": user,
                    "case": get_case(db, case.id),
                    "stages": get_case_stages(db, case.id),
                    "findings": get_case_findings(db, case.id),
                    "csrf_token": csrf_token,
                    "error": str(exc),
                },
                status_code=status.HTTP_400_BAD_REQUEST,
            )

        return RedirectResponse(url=f"/cases/{case.id}", status_code=status.HTTP_303_SEE_OTHER)

    @app.post("/cases/{case_id}/run", response_class=HTMLResponse)
    def run_case_pipeline(
        case_id: str,
        request: Request,
        csrf_token: str = Form(...),
        db: Session = Depends(get_db),  # noqa: B008
    ) -> Response:
        user = get_current_user(request, db, cfg)
        if user is None:
            raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Auth required")
        if not verify_csrf_token(request, csrf_token):
            raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail="Invalid CSRF token")
        if get_case(db, case_id) is None:
            raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Case not found")

        run_pipeline(db, case_id=case_id, actor=user.username, settings=cfg)
        db.commit()
        return RedirectResponse(url=f"/cases/{case_id}", status_code=status.HTTP_303_SEE_OTHER)

    @app.get("/audit", response_class=HTMLResponse)
    def audit_page(
        request: Request,
        db: Session = Depends(get_db),  # noqa: B008
    ) -> Response:
        user = get_current_user(request, db, cfg)
        if user is None:
            return RedirectResponse(url="/login", status_code=status.HTTP_303_SEE_OTHER)
        csrf_token, is_new = _csrf_for(request)
        verification = verify_chain(db)
        resp = templates.TemplateResponse(
            request=request,
            name="audit.html",
            context={
                "user": user,
                "verification": verification,
                "entries": list_audit_entries(db),
                "csrf_token": csrf_token,
            },
        )
        if is_new:
            _set_csrf_cookie(resp, csrf_token)
        return resp

    @app.get("/api/cases")
    def api_list_cases(
        _user: User = Depends(require_user),  # noqa: B008
        db: Session = Depends(get_db),  # noqa: B008
    ) -> JSONResponse:
        rows = list_cases(db)
        return JSONResponse(
            [
                {
                    "id": c.id,
                    "name": c.name,
                    "status": c.status,
                    "apk_sha256": c.apk_sha256,
                    "original_filename": c.original_filename,
                    "created_by": c.created_by,
                    "created_at": c.created_at.isoformat(),
                }
                for c in rows
            ]
        )

    @app.get("/api/cases/{case_id}")
    def api_get_case(
        case_id: str,
        _user: User = Depends(require_user),  # noqa: B008
        db: Session = Depends(get_db),  # noqa: B008
    ) -> JSONResponse:
        c = get_case(db, case_id)
        if c is None:
            raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Case not found")
        stages = get_case_stages(db, case_id)
        return JSONResponse(
            {
                "id": c.id,
                "name": c.name,
                "notes": c.notes,
                "status": c.status,
                "apk_sha256": c.apk_sha256,
                "apk_sha1": c.apk_sha1,
                "apk_md5": c.apk_md5,
                "apk_size_bytes": c.apk_size_bytes,
                "original_filename": c.original_filename,
                "stages": [
                    {
                        "stage_name": s.stage_name,
                        "status": s.status,
                        "reason": s.reason,
                    }
                    for s in stages
                ],
            }
        )

    @app.get("/api/cases/{case_id}/findings")
    def api_get_case_findings(
        case_id: str,
        _user: User = Depends(require_user),  # noqa: B008
        db: Session = Depends(get_db),  # noqa: B008
    ) -> JSONResponse:
        if get_case(db, case_id) is None:
            raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Case not found")
        rows = get_case_findings(db, case_id)
        return JSONResponse(
            [
                {
                    "finding_id": f.finding_id,
                    "stage_name": f.stage_name,
                    "source_tool": f.source_tool,
                    "severity": f.severity,
                    "category": f.category,
                    "title": f.title,
                    "untrusted_text": f.untrusted_text,
                }
                for f in rows
            ]
        )

    @app.get("/api/audit/verify")
    def api_verify_audit(
        _user: User = Depends(require_user),  # noqa: B008
        db: Session = Depends(get_db),  # noqa: B008
    ) -> JSONResponse:
        res = verify_chain(db)
        return JSONResponse(
            {
                "ok": res.ok,
                "total_entries": res.total_entries,
                "tip_hash": res.tip_hash,
                "broken_seq": res.broken_seq,
                "reason": res.reason,
            }
        )

    return app

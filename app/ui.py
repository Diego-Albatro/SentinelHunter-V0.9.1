from __future__ import annotations

from pathlib import Path
from typing import Any, Dict, List, Optional
from urllib.parse import parse_qs, quote

from fastapi import FastAPI, HTTPException, Request, status
from fastapi.responses import FileResponse, HTMLResponse, JSONResponse, RedirectResponse, Response
from fastapi.staticfiles import StaticFiles
from fastapi.templating import Jinja2Templates
from pydantic import ValidationError

from app.main import (
    DuplicateUserError,
    LoginRequest,
    RegisterRequest,
    Scan,
    ScanCreateRequest,
    User,
    create_access_token,
    decode_access_token,
    env_bool,
    hash_password,
    normalize_email,
    require_completed_owned_scan,
    validate_email,
    verify_password,
)


SESSION_COOKIE = "sentinelhunter_session"
MAX_FORM_BYTES = 64 * 1024

APP_DIR = Path(__file__).resolve().parent
TEMPLATES_DIR = APP_DIR / "templates"
STATIC_DIR = APP_DIR / "static"

templates = Jinja2Templates(directory=str(TEMPLATES_DIR))


def short_id(value: object) -> str:
    text = str(value or "")
    return text[:8] if len(text) > 8 else text


def friendly_time(value: object) -> str:
    text = str(value or "")
    if not text:
        return "-"
    return text.replace("T", " ").replace("Z", " UTC")


templates.env.filters["short_id"] = short_id
templates.env.filters["friendly_time"] = friendly_time


async def read_form_fields(request: Request) -> Dict[str, str]:
    body = await request.body()
    if len(body) > MAX_FORM_BYTES:
        raise HTTPException(status_code=status.HTTP_413_REQUEST_ENTITY_TOO_LARGE, detail="Form is too large")
    parsed = parse_qs(body.decode("utf-8", errors="replace"), keep_blank_values=True)
    return {key: values[-1] if values else "" for key, values in parsed.items()}


def safe_next_path(raw_value: Optional[str], default: str = "/dashboard") -> str:
    value = str(raw_value or "").strip()
    if not value or not value.startswith("/") or value.startswith("//"):
        return default
    return value


def login_redirect(request: Request) -> RedirectResponse:
    next_path = request.url.path
    if request.url.query:
        next_path = f"{next_path}?{request.url.query}"
    return RedirectResponse(f"/login?next={quote(next_path)}", status_code=status.HTTP_303_SEE_OTHER)


def set_session_cookie(response: Response, user: User, settings: Any) -> None:
    response.set_cookie(
        SESSION_COOKIE,
        create_access_token(user, settings),
        max_age=settings.jwt_exp_minutes * 60,
        httponly=True,
        secure=env_bool("SENTINELHUNTER_COOKIE_SECURE", False),
        samesite="lax",
    )


def clear_session_cookie(response: Response) -> None:
    response.delete_cookie(SESSION_COOKIE)


def user_from_request(request: Request) -> Optional[User]:
    token = request.cookies.get(SESSION_COOKIE)
    if not token:
        return None
    try:
        payload = decode_access_token(token, request.app.state.settings)
    except HTTPException:
        return None
    return request.app.state.db.get_user_by_id(str(payload["sub"]))


def render(
    request: Request,
    name: str,
    context: Optional[Dict[str, Any]] = None,
    status_code: int = status.HTTP_200_OK,
) -> HTMLResponse:
    data = dict(context or {})
    data.setdefault("user", user_from_request(request))
    data.setdefault("active", "")
    return templates.TemplateResponse(request=request, name=name, context=data, status_code=status_code)


def render_error(
    request: Request,
    title: str,
    message: str,
    status_code: int = status.HTTP_400_BAD_REQUEST,
) -> HTMLResponse:
    return render(
        request,
        "error.html",
        {"title": title, "message": message, "active": ""},
        status_code=status_code,
    )


def require_ui_user(request: Request) -> Optional[RedirectResponse]:
    if user_from_request(request) is None:
        return login_redirect(request)
    return None


def scan_status_counts(scans: List[Scan]) -> Dict[str, int]:
    counts = {"queued": 0, "running": 0, "completed": 0, "failed": 0}
    for scan in scans:
        if scan.status in counts:
            counts[scan.status] += 1
    return counts


def report_summary(report: Any) -> Optional[Dict[str, Any]]:
    if report is None:
        return None
    return {
        "total": report.summary_total,
        "by_severity": report.summary_by_severity,
        "by_type": report.summary_by_type,
        "validated_findings": report.validated_findings,
        "validated_auth_findings": report.validated_auth_findings,
        "delivery_ready": report.delivery_ready,
    }


def scan_status_payload(scan: Scan, report: Any = None) -> Dict[str, Any]:
    completed = scan.status == "completed" and report is not None
    payload = {
        "scan_id": scan.scan_id,
        "short_scan_id": short_id(scan.scan_id),
        "target": scan.target,
        "requested_mode": scan.requested_mode,
        "effective_mode": scan.effective_mode,
        "max_urls": scan.max_urls,
        "crawl_enabled": scan.crawl_enabled,
        "exact_target_only": scan.exact_target_only,
        "status": scan.status,
        "created_at": scan.created_at,
        "started_at": scan.started_at,
        "completed_at": scan.completed_at,
        "error_message": scan.error_message,
        "report_ready": bool(completed),
        "summary": report_summary(report),
        "links": {},
    }
    if completed:
        payload["links"] = {
            "detail": f"/dashboard/scans/{scan.scan_id}",
            "html_report": f"/dashboard/scans/{scan.scan_id}/report/html",
            "json_download": f"/dashboard/scans/{scan.scan_id}/download/json",
            "html_download": f"/dashboard/scans/{scan.scan_id}/download/html",
        }
    else:
        payload["links"] = {"detail": f"/dashboard/scans/{scan.scan_id}"}
    return payload


def scan_values(fields: Optional[Dict[str, str]] = None) -> Dict[str, Any]:
    fields = fields or {}
    return {
        "target": fields.get("target", ""),
        "requested_mode": fields.get("requested_mode", "quick") or "quick",
        "max_urls": fields.get("max_urls", ""),
        "crawl_enabled": fields.get("crawl_enabled", "on") == "on",
        "exact_target_only": fields.get("exact_target_only", "") == "on",
    }


def parse_scan_form(fields: Dict[str, str]) -> ScanCreateRequest:
    max_urls_raw = str(fields.get("max_urls") or "").strip()
    max_urls = int(max_urls_raw) if max_urls_raw else None
    return ScanCreateRequest(
        target=str(fields.get("target") or "").strip(),
        requested_mode=str(fields.get("requested_mode") or "quick").strip(),
        max_urls=max_urls,
        crawl_enabled=fields.get("crawl_enabled") == "on",
        exact_target_only=fields.get("exact_target_only") == "on",
    )


def html_report_response(request: Request, scan_id: str, user: User) -> HTMLResponse:
    scan = require_completed_owned_scan(request.app.state.db, scan_id, user)
    path = request.app.state.storage.safe_report_path(scan.report_html_path)
    if path is None or not path.is_file():
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="HTML report not found")
    return HTMLResponse(content=path.read_text(encoding="utf-8"))


def json_download_response(request: Request, scan_id: str, user: User) -> FileResponse:
    scan = require_completed_owned_scan(request.app.state.db, scan_id, user)
    path = request.app.state.storage.safe_report_path(scan.report_json_path)
    if path is None or not path.is_file():
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="JSON report not found")
    return FileResponse(path, media_type="application/json", filename=f"sentinelhunter-{scan.scan_id}.json")


def attach_ui_routes(app: FastAPI) -> None:
    app.mount("/static", StaticFiles(directory=str(STATIC_DIR)), name="static")

    @app.get("/", response_class=HTMLResponse)
    def root(request: Request) -> RedirectResponse:
        if user_from_request(request):
            return RedirectResponse("/dashboard", status_code=status.HTTP_303_SEE_OTHER)
        return RedirectResponse("/login", status_code=status.HTTP_303_SEE_OTHER)

    @app.get("/register", response_class=HTMLResponse)
    def register_page(request: Request) -> HTMLResponse:
        if user_from_request(request):
            return RedirectResponse("/dashboard", status_code=status.HTTP_303_SEE_OTHER)
        return render(request, "register.html", {"title": "Create Account", "values": {}, "active": "auth"})

    @app.post("/register", response_class=HTMLResponse)
    async def register_action(request: Request) -> HTMLResponse:
        fields = await read_form_fields(request)
        try:
            payload = RegisterRequest(email=fields.get("email", ""), password=fields.get("password", ""))
            email = normalize_email(payload.email)
            validate_email(email)
            user = request.app.state.db.create_user(email=email, password_hash=hash_password(payload.password))
        except DuplicateUserError:
            return render(
                request,
                "register.html",
                {"title": "Create Account", "error": "Email is already registered.", "values": fields},
                status_code=status.HTTP_409_CONFLICT,
            )
        except (HTTPException, ValidationError) as exc:
            detail = exc.detail if isinstance(exc, HTTPException) else "Enter a valid email and password."
            return render(
                request,
                "register.html",
                {"title": "Create Account", "error": detail, "values": fields},
                status_code=status.HTTP_400_BAD_REQUEST,
            )

        response = RedirectResponse("/dashboard", status_code=status.HTTP_303_SEE_OTHER)
        set_session_cookie(response, user, request.app.state.settings)
        return response

    @app.get("/login", response_class=HTMLResponse)
    def login_page(request: Request, next: str = "/dashboard") -> HTMLResponse:
        if user_from_request(request):
            return RedirectResponse(safe_next_path(next), status_code=status.HTTP_303_SEE_OTHER)
        return render(
            request,
            "login.html",
            {"title": "Log In", "next_path": safe_next_path(next), "values": {}, "active": "auth"},
        )

    @app.post("/login", response_class=HTMLResponse)
    async def login_action(request: Request) -> HTMLResponse:
        fields = await read_form_fields(request)
        next_path = safe_next_path(fields.get("next") or "/dashboard")
        try:
            payload = LoginRequest(email=fields.get("email", ""), password=fields.get("password", ""))
        except ValidationError:
            return render(
                request,
                "login.html",
                {
                    "title": "Log In",
                    "error": "Enter your email and password.",
                    "next_path": next_path,
                    "values": fields,
                },
                status_code=status.HTTP_400_BAD_REQUEST,
            )
        user = request.app.state.db.get_user_by_email(normalize_email(payload.email))
        if user is None or not verify_password(payload.password, user.password_hash):
            return render(
                request,
                "login.html",
                {
                    "title": "Log In",
                    "error": "Invalid email or password.",
                    "next_path": next_path,
                    "values": fields,
                },
                status_code=status.HTTP_401_UNAUTHORIZED,
            )
        response = RedirectResponse(next_path, status_code=status.HTTP_303_SEE_OTHER)
        set_session_cookie(response, user, request.app.state.settings)
        return response

    @app.post("/logout", response_class=HTMLResponse)
    def logout() -> RedirectResponse:
        response = RedirectResponse("/login", status_code=status.HTTP_303_SEE_OTHER)
        clear_session_cookie(response)
        return response

    @app.post("/dashboard/billing/upgrade", response_class=HTMLResponse)
    def upgrade_from_dashboard(request: Request) -> RedirectResponse:
        redirect = require_ui_user(request)
        if redirect:
            return redirect
        user = user_from_request(request)
        request.app.state.db.upgrade_user_to_pro(user.user_id)
        return RedirectResponse("/dashboard", status_code=status.HTTP_303_SEE_OTHER)

    @app.get("/dashboard", response_class=HTMLResponse)
    def dashboard(request: Request) -> HTMLResponse:
        redirect = require_ui_user(request)
        if redirect:
            return redirect
        user = user_from_request(request)
        scans = request.app.state.db.list_scans_for_user(user.user_id)
        return render(
            request,
            "dashboard.html",
            {
                "title": "Dashboard",
                "active": "dashboard",
                "scans": scans,
                "recent_scans": scans[:5],
                "status_counts": scan_status_counts(scans),
                "billing": request.app.state.billing.status(),
            },
        )

    @app.get("/dashboard/scans", response_class=HTMLResponse)
    def scans_page(request: Request) -> HTMLResponse:
        redirect = require_ui_user(request)
        if redirect:
            return redirect
        user = user_from_request(request)
        scans = request.app.state.db.list_scans_for_user(user.user_id)
        return render(request, "scans.html", {"title": "Scans", "active": "scans", "scans": scans})

    @app.get("/dashboard/scans/status")
    def scans_status(request: Request) -> JSONResponse:
        user = user_from_request(request)
        if user is None:
            return JSONResponse({"detail": "Authentication required"}, status_code=status.HTTP_401_UNAUTHORIZED)
        scans = request.app.state.db.list_scans_for_user(user.user_id)
        return JSONResponse(
            {
                "items": [
                    scan_status_payload(scan, request.app.state.db.get_report(scan.scan_id))
                    for scan in scans
                ],
                "poll_interval_ms": 4000,
            }
        )

    @app.get("/dashboard/scans/new", response_class=HTMLResponse)
    def new_scan_page(request: Request) -> HTMLResponse:
        redirect = require_ui_user(request)
        if redirect:
            return redirect
        return render(
            request,
            "scan_new.html",
            {"title": "New Scan", "active": "new_scan", "values": scan_values()},
        )

    @app.post("/dashboard/scans/new", response_class=HTMLResponse)
    async def create_scan_from_ui(request: Request) -> HTMLResponse:
        redirect = require_ui_user(request)
        if redirect:
            return redirect
        fields = await read_form_fields(request)
        try:
            payload = parse_scan_form(fields)
            scan = request.app.state.scan_service.create_scan(user_from_request(request), payload)
        except ValueError:
            return render(
                request,
                "scan_new.html",
                {
                    "title": "New Scan",
                    "active": "new_scan",
                    "error": "Max URLs must be a whole number.",
                    "values": scan_values(fields),
                },
                status_code=status.HTTP_400_BAD_REQUEST,
            )
        except ValidationError as exc:
            message = "; ".join(error.get("msg", "Invalid scan request") for error in exc.errors())
            return render(
                request,
                "scan_new.html",
                {"title": "New Scan", "active": "new_scan", "error": message, "values": scan_values(fields)},
                status_code=status.HTTP_400_BAD_REQUEST,
            )
        except HTTPException as exc:
            return render(
                request,
                "scan_new.html",
                {"title": "New Scan", "active": "new_scan", "error": exc.detail, "values": scan_values(fields)},
                status_code=exc.status_code,
            )
        return RedirectResponse(f"/dashboard/scans/{scan.scan_id}", status_code=status.HTTP_303_SEE_OTHER)

    @app.get("/dashboard/scans/{scan_id}", response_class=HTMLResponse)
    def scan_detail_page(request: Request, scan_id: str) -> HTMLResponse:
        redirect = require_ui_user(request)
        if redirect:
            return redirect
        user = user_from_request(request)
        scan = request.app.state.db.get_scan_for_user(scan_id, user.user_id)
        if scan is None:
            return render_error(request, "Scan Not Found", "That scan is not available.", status.HTTP_404_NOT_FOUND)
        report = request.app.state.db.get_report(scan.scan_id)
        return render(
            request,
            "scan_detail.html",
            {
                "title": "Scan Detail",
                "active": "scans",
                "scan": scan,
                "report": report,
                "summary": report_summary(report),
            },
        )

    @app.get("/dashboard/scans/{scan_id}/status")
    def scan_detail_status(request: Request, scan_id: str) -> JSONResponse:
        user = user_from_request(request)
        if user is None:
            return JSONResponse({"detail": "Authentication required"}, status_code=status.HTTP_401_UNAUTHORIZED)
        scan = request.app.state.db.get_scan_for_user(scan_id, user.user_id)
        if scan is None:
            return JSONResponse({"detail": "Scan not found"}, status_code=status.HTTP_404_NOT_FOUND)
        report = request.app.state.db.get_report(scan.scan_id)
        return JSONResponse({"scan": scan_status_payload(scan, report), "poll_interval_ms": 4000})

    @app.get("/dashboard/scans/{scan_id}/report/html", response_class=HTMLResponse)
    def open_html_report(request: Request, scan_id: str) -> HTMLResponse:
        redirect = require_ui_user(request)
        if redirect:
            return redirect
        try:
            return html_report_response(request, scan_id, user_from_request(request))
        except HTTPException as exc:
            return render_error(request, "Report Unavailable", str(exc.detail), exc.status_code)

    @app.get("/dashboard/scans/{scan_id}/download/json")
    def download_json_report(request: Request, scan_id: str) -> FileResponse:
        redirect = require_ui_user(request)
        if redirect:
            return redirect
        try:
            return json_download_response(request, scan_id, user_from_request(request))
        except HTTPException as exc:
            return render_error(request, "Report Unavailable", str(exc.detail), exc.status_code)

    @app.get("/dashboard/scans/{scan_id}/download/html")
    def download_html_report(request: Request, scan_id: str) -> FileResponse:
        redirect = require_ui_user(request)
        if redirect:
            return redirect
        user = user_from_request(request)
        try:
            scan = require_completed_owned_scan(request.app.state.db, scan_id, user)
            path = request.app.state.storage.safe_report_path(scan.report_html_path)
            if path is None or not path.is_file():
                raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="HTML report not found")
            return FileResponse(path, media_type="text/html", filename=f"sentinelhunter-{scan.scan_id}.html")
        except HTTPException as exc:
            return render_error(request, "Report Unavailable", str(exc.detail), exc.status_code)

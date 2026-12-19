"""Weboberfläche von Webspace Guard."""
import hmac
import hashlib
import logging
import os
import secrets
import tempfile
from pathlib import Path
from urllib.parse import quote

from fastapi import Depends, FastAPI, Form, HTTPException, Request
from fastapi.responses import FileResponse, HTMLResponse, RedirectResponse
from fastapi.security import HTTPBasic, HTTPBasicCredentials
from fastapi.staticfiles import StaticFiles
from fastapi.templating import Jinja2Templates

from . import db, scanner
from .gitrepo import Repo
from .notify import notify
from .transfer import RemoteError, open_remote

logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s %(name)s: %(message)s")

HERE = Path(__file__).parent
ADMIN_USER = os.environ.get("ADMIN_USER", "admin")
ADMIN_PASSWORD = os.environ.get("ADMIN_PASSWORD", "")

security = HTTPBasic(auto_error=False)


def auth(creds: HTTPBasicCredentials | None = Depends(security)):
    if not ADMIN_PASSWORD:
        return  # kein Passwort gesetzt -> offen (nur lokal betreiben!)
    ok = creds and hmac.compare_digest(creds.username, ADMIN_USER) and \
        hmac.compare_digest(creds.password, ADMIN_PASSWORD)
    if not ok:
        raise HTTPException(401, "Anmeldung erforderlich", headers={"WWW-Authenticate": "Basic"})


app = FastAPI(title="Webspace Guard", dependencies=[Depends(auth)], docs_url=None, redoc_url=None)
app.mount("/static", StaticFiles(directory=HERE / "static"), name="static")
templates = Jinja2Templates(directory=HERE / "templates")

# CSRF-Schutz: fester Token pro Installation, in jedem Formular mitgeschickt
CSRF_TOKEN = hashlib.sha256(db._load_key() + b"csrf").hexdigest()[:32]
templates.env.globals["csrf"] = CSRF_TOKEN
templates.env.globals["auth_off"] = not ADMIN_PASSWORD
templates.env.globals["version"] = os.environ.get("APP_VERSION", "dev")


def check_csrf(token: str):
    if not secrets.compare_digest(token or "", CSRF_TOKEN):
        raise HTTPException(400, "Ungültiges Formular (CSRF). Seite neu laden.")


def redirect(url: str, msg: str = ""):
    if msg:
        url += ("&" if "?" in url else "?") + "msg=" + quote(msg)
    return RedirectResponse(url, status_code=303)


def render(request: Request, name: str, **ctx):
    ctx.setdefault("msg", request.query_params.get("msg", ""))
    return templates.TemplateResponse(request, name, ctx)


@app.on_event("startup")
def startup():
    db.init()
    scanner.start_scheduler()


# ---------------------------------------------------------------- Übersicht

@app.get("/", response_class=HTMLResponse)
def index(request: Request):
    sites = db.list_sites()
    for s in sites:
        repo = Repo(s["id"])
        s["pending"] = len(repo.pending()) if repo.gitdir.exists() else 0
        s["running"] = scanner.is_running(s["id"])
        s["progress"] = scanner.PROGRESS.get(s["id"])
    return render(request, "index.html", sites=sites)


# ---------------------------------------------------------------- Webspace anlegen/ändern

def _form_to_site(form) -> dict:
    proto = form.get("protocol", "ftp")
    return {
        "name": form.get("name", "").strip() or form.get("host", ""),
        "protocol": proto if proto in ("ftp", "ftps", "sftp", "ssh") else "ftp",
        "host": form.get("host", "").strip(),
        "port": int(form.get("port") or (22 if proto in ("sftp", "ssh") else 21)),
        "username": form.get("username", "").strip(),
        "password": form.get("password", ""),
        "remote_root": form.get("remote_root", "/").strip() or "/",
        "excludes": form.get("excludes", "").replace("\r\n", "\n"),
        "interval_minutes": max(5, int(form.get("interval_minutes") or 60)),
        "full_check_hours": max(0, int(form.get("full_check_hours") or 0)),
        "connections": min(8, max(1, int(form.get("connections") or 3))),
        "enabled": 1 if form.get("enabled") else 0,
    }


@app.get("/site/new", response_class=HTMLResponse)
def site_new(request: Request):
    site = {"id": None, "name": "", "protocol": "ftp", "host": "", "port": 21, "username": "",
            "remote_root": "/", "excludes": db.DEFAULT_EXCLUDES, "interval_minutes": 60,
            "full_check_hours": 24, "connections": 3, "enabled": 1}
    return render(request, "site_form.html", site=site, has_password=False)


@app.post("/site/new")
async def site_create(request: Request):
    form = await request.form()
    check_csrf(form.get("csrf"))
    data = _form_to_site(form)
    if not data["host"]:
        return redirect("/site/new", "Server fehlt.")
    sid = db.save_site(data)
    return redirect(f"/site/{sid}", "Webspace angelegt. Starten Sie die Erstsicherung mit „Jetzt prüfen“.")


@app.get("/site/{sid}/edit", response_class=HTMLResponse)
def site_edit(request: Request, sid: int):
    site = db.get_site(sid) or _404()
    return render(request, "site_form.html", site=site, has_password=bool(site["password_enc"]))


@app.post("/site/{sid}/edit")
async def site_update(request: Request, sid: int):
    form = await request.form()
    check_csrf(form.get("csrf"))
    db.get_site(sid) or _404()
    db.save_site(_form_to_site(form), sid)
    return redirect(f"/site/{sid}", "Gespeichert.")


@app.post("/site/{sid}/delete")
def site_delete(sid: int, csrf: str = Form(""), delete_backup: str = Form("")):
    check_csrf(csrf)
    db.delete_site(sid)
    if delete_backup:
        Repo(sid).remove()
    return redirect("/", "Webspace entfernt.")


@app.post("/site/{sid}/test")
def site_test(sid: int, csrf: str = Form("")):
    check_csrf(csrf)
    site = db.get_site(sid) or _404()
    try:
        with open_remote(site, db.site_password(site)) as r:
            entries = r.listdir(r.root)
        names = ", ".join(sorted(e[0] for e in entries)[:15])
        return redirect(f"/site/{sid}", f"Verbindung OK. Im Wurzelordner: {names}")
    except (RemoteError, Exception) as e:  # noqa: BLE001
        return redirect(f"/site/{sid}", f"Verbindung fehlgeschlagen: {e}")


def _404():
    raise HTTPException(404, "Nicht gefunden")


# ---------------------------------------------------------------- Detailseite

@app.get("/site/{sid}", response_class=HTMLResponse)
def site_detail(request: Request, sid: int):
    site = db.get_site(sid) or _404()
    repo = Repo(sid)
    items = scanner.pending_with_assessment(sid)
    return render(request, "site.html", site=site, items=items,
                  running=scanner.is_running(sid),
                  progress=scanner.PROGRESS.get(sid),
                  hits=scanner.initial_hits(sid),
                  history=repo.history(15) if repo.gitdir.exists() else [],
                  runs=db.list_runs(sid, 15),
                  size_mb=repo.size_mb() if repo.base.exists() else 0)


@app.post("/site/{sid}/run")
def site_run(sid: int, csrf: str = Form(""), full: str = Form("")):
    check_csrf(csrf)
    db.get_site(sid) or _404()
    scanner.run_in_background(sid, force_full=bool(full))
    return redirect(f"/site/{sid}", "Prüfung gestartet …")


@app.get("/site/{sid}/diff", response_class=HTMLResponse)
def site_diff(request: Request, sid: int, path: str):
    site = db.get_site(sid) or _404()
    items = {i["path"]: i for i in scanner.pending_with_assessment(sid)}
    item = items.get(path) or {"path": path, "kind": "Bestand", "level": "", "reasons": []}
    kind = item["kind"] if item["kind"] != "Bestand" else "neu"
    text = Repo(sid).diff(path, kind)
    return render(request, "diff.html", site=site, item=item, text=text)


@app.post("/site/{sid}/approve")
async def site_approve(request: Request, sid: int):
    form = await request.form()
    check_csrf(form.get("csrf"))
    paths = form.getlist("paths")
    if form.get("all"):
        paths = None
    elif not paths:
        return redirect(f"/site/{sid}", "Keine Dateien ausgewählt.")
    msg = scanner.approve(sid, paths, form.get("note", "").strip())
    return redirect(f"/site/{sid}", msg)


@app.post("/site/{sid}/restore", response_class=HTMLResponse)
async def site_restore(request: Request, sid: int):
    form = await request.form()
    check_csrf(form.get("csrf"))
    site = db.get_site(sid) or _404()
    paths = form.getlist("paths")
    if not paths:
        return redirect(f"/site/{sid}", "Keine Dateien ausgewählt.")
    try:
        results = scanner.restore(sid, paths)
    except Exception as e:  # noqa: BLE001
        results = [f"FEHLER: {e}"]
    return render(request, "result.html", site=site, title="Wiederherstellung", results=results)


@app.post("/site/{sid}/rescan")
def site_rescan(sid: int, csrf: str = Form("")):
    check_csrf(csrf)
    db.get_site(sid) or _404()
    if scanner.is_running(sid):
        return redirect(f"/site/{sid}", "Bitte warten, bis die laufende Prüfung fertig ist.")
    n = scanner.rescan_bestand(sid)
    return redirect(f"/site/{sid}", f"Bestand durchsucht: {n} verdächtige Dateien." if n
                    else "Bestand durchsucht: keine verdächtigen Dateien.")


@app.post("/site/{sid}/dismiss-hits")
def site_dismiss(sid: int, csrf: str = Form("")):
    check_csrf(csrf)
    scanner.dismiss_initial_hits(sid)
    return redirect(f"/site/{sid}", "Hinweise ausgeblendet.")


@app.get("/site/{sid}/backup.zip")
def site_zip(sid: int):
    site = db.get_site(sid) or _404()
    repo = Repo(sid)
    if not repo.has_baseline():
        _404()
    tmp = Path(tempfile.mkdtemp()) / f"{site['name'].replace(' ', '_')}-bestaetigt.zip"
    repo.archive(tmp)
    return FileResponse(tmp, filename=tmp.name, media_type="application/zip")


# ---------------------------------------------------------------- Einstellungen

SETTING_KEYS = ["smtp_host", "smtp_port", "smtp_security", "smtp_user", "smtp_password",
                "mail_from", "mail_to", "telegram_token", "telegram_chat_id", "notify_level"]


@app.get("/settings", response_class=HTMLResponse)
def settings_page(request: Request):
    s = db.get_settings()
    return render(request, "settings.html", s=s,
                  has_smtp_pw=bool(s.get("smtp_password")), has_tg=bool(s.get("telegram_token")))


@app.post("/settings")
async def settings_save(request: Request):
    form = await request.form()
    check_csrf(form.get("csrf"))
    db.save_settings({k: (form.get(k) or "").strip() for k in SETTING_KEYS})
    if form.get("test"):
        s = db.get_settings()
        if not ((s.get("smtp_host") and s.get("mail_to")) or (s.get("telegram_token") and s.get("telegram_chat_id"))):
            return redirect("/settings", "Kein Kanal vollständig eingerichtet.")
        errs = notify(s,"[Webspace Guard] Testnachricht",
                      "Wenn Sie das lesen, funktioniert die Benachrichtigung.")
        return redirect("/settings", "Test gesendet." if not errs else "Fehler: " + "; ".join(errs))
    return redirect("/settings", "Gespeichert.")

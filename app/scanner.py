"""Prüflauf, Freigabe, Wiederherstellung und Zeitsteuerung."""
import hashlib
import logging
import os
import queue
import threading
import time
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timedelta

from . import db, rsync
from .gitrepo import Repo
from .heuristics import assess, scan_tree
from .notify import notify
from .transfer import is_excluded, open_remote, parse_excludes

log = logging.getLogger("scanner")
BASE_URL = os.environ.get("BASE_URL", "http://localhost:8080").rstrip("/")

_locks: dict[int, threading.Lock] = {}
_locks_guard = threading.Lock()
_pool = ThreadPoolExecutor(max_workers=2)
_queued: set[int] = set()
PROGRESS: dict[int, dict] = {}   # Live-Fortschritt laufender Prüfungen


def site_lock(site_id: int) -> threading.Lock:
    with _locks_guard:
        return _locks.setdefault(site_id, threading.Lock())


def is_running(site_id: int) -> bool:
    return site_id in _queued or site_lock(site_id).locked()


def now() -> datetime:
    return datetime.now().replace(microsecond=0)


def _parse(ts):
    return datetime.fromisoformat(ts) if ts else None


def pending_with_assessment(site_id: int) -> list[dict]:
    repo = Repo(site_id)
    if not repo.gitdir.exists():
        return []
    items = repo.pending()
    for it in items:
        it.update(assess(it["path"], it["kind"], repo.work))
    order = {"hoch": 0, "mittel": 1, "niedrig": 2}
    items.sort(key=lambda i: (order[i["level"]], i["path"]))
    return items


def _fmt_list(items, limit=25):
    lines = []
    for it in items[:limit]:
        mark = "⚠ " if it["level"] == "hoch" else ""
        why = f" ({', '.join(it['reasons'])})" if it.get("reasons") else ""
        lines.append(f"{mark}[{it['kind']}] {it['path']}{why}")
    if len(items) > limit:
        lines.append(f"… und {len(items) - limit} weitere")
    return "\n".join(lines)


# ---------------------------------------------------------------- Prüflauf

def run_check(site_id: int, force_full: bool = False) -> str:
    lock = site_lock(site_id)
    if not lock.acquire(blocking=False):
        _queued.discard(site_id)
        return "Prüfung läuft bereits."
    _queued.discard(site_id)
    try:
        return _run_check(site_id, force_full)
    finally:
        PROGRESS.pop(site_id, None)
        lock.release()


def _run_check(site_id: int, force_full: bool) -> str:
    site = db.get_site(site_id)
    if not site:
        return "Webspace nicht gefunden."
    settings = db.get_settings()
    repo = Repo(site_id)
    repo.ensure()
    started = now()
    first = not repo.has_baseline()
    last_full = _parse(site["last_full_run"])
    full = force_full or first or (
        site["full_check_hours"] > 0 and (not last_full or started - last_full >= timedelta(hours=site["full_check_hours"])))
    run_id = db.add_run(site_id, started.isoformat(), "Vollprüfung" if full else "Schnellprüfung")
    patterns = parse_excludes(site["excludes"])

    try:
        prog = PROGRESS[site_id] = {"phase": "Verbinde", "dirs": 0, "files": 0, "total": 0,
                                    "done": 0, "bytes": 0, "total_bytes": 0, "current": ""}
        password = db.site_password(site)

        warn = ""
        if site["protocol"] == "ssh":
            prog.update(phase="rsync", percent=0, checked=0)
            log.info("%s: rsync startet (%s)", site["name"], "Prüfsummen" if full and not first else "Größe/Zeit")
            downloaded, warn = rsync.pull(site, password, repo.work, patterns,
                                          checksum=full and not first, progress=prog)
            remote_files = {}
            for f in repo.work.rglob("*"):
                if f.is_file():
                    rel = f.relative_to(repo.work).as_posix()
                    if not rel.startswith(".rsync-partial/"):
                        st = f.stat()
                        remote_files[rel] = (st.st_size, str(int(st.st_mtime)))
            if not remote_files:
                raise RuntimeError("Keine Dateien gefunden – Wurzelordner oder Ausschlüsse prüfen.")
        else:
            def on_walk(dirs, files, current):
                prog.update(phase="Lese Verzeichnisse", dirs=dirs, files=files, current=current)
                if dirs % 250 == 0:
                    log.info("%s: %d Ordner gelesen, %d Dateien gefunden", site["name"], dirs, files)

            with open_remote(site, password) as remote:
                remote_files = remote.walk(patterns, on_walk)
            if not remote_files:
                raise RuntimeError("Keine Dateien gefunden – Wurzelordner oder Ausschlüsse prüfen.")

            state = repo.load_state()
            if first:
                # Fortsetzen einer abgebrochenen Erstsicherung: vorhandene Dateien gleicher Größe übernehmen
                for rel, meta in remote_files.items():
                    f = repo.work / rel
                    if rel not in state and f.is_file() and f.stat().st_size == meta[0]:
                        state[rel] = meta
            todo = [rel for rel, meta in remote_files.items()
                    if (full and not first) or state.get(rel) != meta or not (repo.work / rel).exists()]
            prog.update(phase="Übertrage Dateien", files=len(remote_files), total=len(todo), done=0,
                        total_bytes=sum(remote_files[r][0] for r in todo), current="")
            log.info("%s: %d Dateien, %d zu übertragen (%s)", site["name"], len(remote_files), len(todo),
                     "Vollprüfung" if full else "Schnellprüfung")
            errors = _download_parallel(site, password, repo, remote_files, todo, state, prog)
            downloaded = len(todo) - len(errors)
            repo.save_state(state)
            if errors:
                raise RuntimeError(f"{len(errors)} Dateien konnten nicht übertragen werden "
                                   f"(der nächste Lauf setzt fort): " + "; ".join(errors[:3]))

        if full and not first:
            # Git-Statuscache verwerfen, damit Inhalte neu verglichen werden – auch bei
            # Dateien, deren Größe und Zeit ein Angreifer unverändert gelassen hat.
            repo.git("read-tree", "HEAD")

        # Lokal vorhandene, aber auf dem Server fehlende oder neu ausgeschlossene Dateien
        newly_excluded = []
        for f in list(repo.work.rglob("*")):
            if not f.is_file() or f.name.endswith(".wsg-part") or ".rsync-partial" in f.parts:
                continue
            rel = f.relative_to(repo.work).as_posix()
            if is_excluded(rel, False, patterns):
                f.unlink()
                newly_excluded.append(rel)
            elif rel not in remote_files:
                f.unlink()
        _prune_empty_dirs(repo.work)
        repo.save_state(dict(remote_files))
        prog.update(phase="Vergleiche", current="")

        if first:
            repo.commit(f"Erstsicherung {started:%d.%m.%Y %H:%M}")
            hits = scan_tree(repo.work)
            msg = f"Erstsicherung angelegt: {len(remote_files)} Dateien."
            if hits:
                msg += f" {len(hits)} verdächtige Dateien im Bestand!"
                notify(settings, f"[Webspace Guard] {site['name']}: {len(hits)} verdächtige Dateien im Bestand",
                       "Bei der Erstsicherung wurden verdächtige Dateien gefunden. "
                       "Diese gehören jetzt zur Basis – bitte unbedingt prüfen:\n\n"
                       + _fmt_list(hits, 50) + f"\n\n{BASE_URL}/site/{site_id}")
            db.update_site(site_id, last_run=started.isoformat(), last_full_run=started.isoformat(),
                           last_status="Warnung" if hits else "OK", last_message=msg, last_notified_hash="")
            db.finish_run(run_id, finished=now().isoformat(), status="OK", message=msg,
                          pending=0, suspicious=len(hits))
            _save_initial_hits(repo, hits)
            return msg

        if newly_excluded:
            repo.git("add", "-A", "--", *newly_excluded[:5000])
            repo.git("commit", "-q", "-m", f"{len(newly_excluded)} ausgeschlossene Dateien aus der Sicherung entfernt")

        items = pending_with_assessment(site_id)
        susp = [i for i in items if i["suspicious"]]
        status = "Verdacht" if susp else ("Änderungen" if items else "OK")
        msg = (f"{len(remote_files)} Dateien, {downloaded} übertragen. "
               + (f"{len(items)} unbestätigte Änderungen, davon {len(susp)} verdächtig." if items else "Keine Änderungen.")
               + (f" {warn}" if warn else ""))

        fingerprint = hashlib.sha1("|".join(
            f"{i['kind']}:{i['path']}:{remote_files.get(i['path'])}" for i in items).encode()).hexdigest() if items else ""
        want = items and (settings.get("notify_level") == "all" or susp)
        if want and fingerprint != (site["last_notified_hash"] or ""):
            subject = (f"[Webspace Guard] ⚠ {site['name']}: {len(susp)} verdächtige Änderungen" if susp
                       else f"[Webspace Guard] {site['name']}: {len(items)} Änderungen")
            body = (f"Webspace: {site['name']} ({site['host']})\nZeit: {started:%d.%m.%Y %H:%M}\n\n"
                    + _fmt_list(items) + f"\n\nPrüfen und bestätigen: {BASE_URL}/site/{site_id}")
            errs = notify(settings, subject, body)
            if errs:
                msg += " Benachrichtigung fehlgeschlagen: " + "; ".join(errs)
        db.update_site(site_id, last_run=started.isoformat(), last_status=status, last_message=msg,
                       last_notified_hash=fingerprint,
                       **({"last_full_run": started.isoformat()} if full else {}))
        db.finish_run(run_id, finished=now().isoformat(), status=status, message=msg,
                      pending=len(items), suspicious=len(susp))
        return msg

    except Exception as e:  # noqa: BLE001
        log.exception("Prüfung %s fehlgeschlagen", site["name"])
        msg = f"Fehler: {e}"
        if site["last_status"] != "Fehler":
            notify(settings, f"[Webspace Guard] {site['name']}: Prüfung fehlgeschlagen",
                   f"{msg}\n\n{BASE_URL}/site/{site_id}")
        db.update_site(site_id, last_run=started.isoformat(), last_status="Fehler", last_message=msg)
        db.finish_run(run_id, finished=now().isoformat(), status="Fehler", message=msg)
        return msg


def _download_parallel(site, password, repo, remote_files, todo, state, prog) -> list[str]:
    """Lädt Dateien über mehrere Verbindungen. Speichert den Zwischenstand regelmäßig,
    damit ein abgebrochener Lauf beim nächsten Mal fortgesetzt wird."""
    if not todo:
        return []
    q: queue.Queue = queue.Queue()
    for rel in todo:
        q.put(rel)
    plock = threading.Lock()
    errors: list[str] = []
    n = max(1, min(int(site.get("connections") or 3), 8, len(todo)))

    def worker():
        remote = None
        try:
            while True:
                try:
                    rel = q.get_nowait()
                except queue.Empty:
                    return
                ok = False
                for attempt in range(2):
                    try:
                        if remote is None:
                            remote = open_remote(site, password)
                            remote.connect()
                        remote.download(rel, repo.work / rel)
                        ok = True
                        break
                    except Exception as e:  # noqa: BLE001
                        if remote is not None:
                            try:
                                remote.close()
                            except Exception:  # noqa: BLE001
                                pass
                            remote = None
                        if attempt == 1:
                            with plock:
                                errors.append(f"{rel}: {e}")
                with plock:
                    if ok:
                        state[rel] = remote_files[rel]
                    prog["done"] += 1
                    prog["bytes"] += remote_files[rel][0]
                    prog["current"] = rel
                    if prog["done"] % 250 == 0:
                        repo.save_state(state)
                        log.info("%s: %d/%d Dateien übertragen", site["name"], prog["done"], prog["total"])
                    if len(errors) > 50:
                        return  # Verbindung offenbar dauerhaft gestört
        finally:
            if remote is not None:
                try:
                    remote.close()
                except Exception:  # noqa: BLE001
                    pass

    threads = [threading.Thread(target=worker, daemon=True) for _ in range(n)]
    for t in threads:
        t.start()
    for t in threads:
        t.join()
    return errors


def _prune_empty_dirs(root):
    for d in sorted((p for p in root.rglob("*") if p.is_dir()), key=lambda p: len(p.parts), reverse=True):
        try:
            d.rmdir()
        except OSError:
            pass


def _save_initial_hits(repo: Repo, hits):
    import json
    (repo.base / "initial_hits.json").write_text(json.dumps(hits, ensure_ascii=False))


def initial_hits(site_id: int) -> list[dict]:
    import json
    f = Repo(site_id).base / "initial_hits.json"
    return json.loads(f.read_text()) if f.exists() else []


def rescan_bestand(site_id: int) -> int:
    """Durchsucht den bestätigten Stand erneut (z. B. nach verbesserten Mustern)."""
    with site_lock(site_id):
        repo = Repo(site_id)
        hits = scan_tree(repo.work)
        _save_initial_hits(repo, hits)
        return len(hits)


def dismiss_initial_hits(site_id: int):
    f = Repo(site_id).base / "initial_hits.json"
    f.unlink(missing_ok=True)


# ---------------------------------------------------------------- Freigabe / Restore

def approve(site_id: int, paths: list[str] | None, note: str = "") -> str:
    with site_lock(site_id):
        repo = Repo(site_id)
        items = repo.pending()
        if not items:
            return "Keine offenen Änderungen."
        sel = paths if paths else [i["path"] for i in items]
        msg = f"Bestätigt: {len(sel)} Datei(en)" + (f" – {note}" if note else "")
        repo.commit(msg, sel)
        db.update_site(site_id, last_notified_hash="",
                       last_status="OK" if not repo.pending() else "Änderungen")
        return msg


def restore(site_id: int, paths: list[str]) -> list[str]:
    """Setzt Dateien auf dem Server auf den bestätigten Stand zurück.
    Neue Dateien werden auf dem Server gelöscht."""
    site = db.get_site(site_id)
    repo = Repo(site_id)
    results = []
    with site_lock(site_id):
        kinds = {i["path"]: i["kind"] for i in repo.pending()}
        state = repo.load_state()
        with open_remote(site, db.site_password(site)) as remote:
            for p in paths:
                kind = kinds.get(p)
                if not kind:
                    results.append(f"{p}: keine offene Änderung")
                    continue
                try:
                    local = repo.work / p
                    if kind == "neu":
                        remote.delete(p)
                        local.unlink(missing_ok=True)
                        results.append(f"{p}: auf dem Server gelöscht")
                    else:
                        content = repo.baseline_content(p)
                        if content is None:
                            raise RuntimeError("nicht in der Sicherung")
                        local.parent.mkdir(parents=True, exist_ok=True)
                        local.write_bytes(content)
                        remote.upload(local, p)
                        results.append(f"{p}: wiederhergestellt")
                    state.pop(p, None)  # nächster Lauf vergleicht neu
                except Exception as e:  # noqa: BLE001
                    results.append(f"{p}: FEHLER {e}")
        repo.save_state(state)
        db.update_site(site_id, last_notified_hash="",
                       last_status="OK" if not repo.pending() else "Änderungen")
    return results


def run_in_background(site_id: int, force_full=False):
    if site_id in _queued:
        return
    _queued.add(site_id)
    _pool.submit(run_check, site_id, force_full)


# ---------------------------------------------------------------- Zeitsteuerung

def scheduler_loop(stop: threading.Event):
    while not stop.is_set():
        try:
            for s in db.list_sites():
                if not s["enabled"] or is_running(s["id"]):
                    continue
                last = _parse(s["last_run"])
                if not last or now() - last >= timedelta(minutes=max(5, s["interval_minutes"])):
                    run_in_background(s["id"])
        except Exception:  # noqa: BLE001
            log.exception("Scheduler-Fehler")
        stop.wait(30)


def start_scheduler() -> threading.Event:
    stop = threading.Event()
    threading.Thread(target=scheduler_loop, args=(stop,), daemon=True).start()
    return stop

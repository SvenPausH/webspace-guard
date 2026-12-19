"""Einfache Bewertung geänderter Dateien. Ersetzt keinen Virenscanner,
priorisiert aber, was man sich zuerst ansehen sollte."""
import re
from pathlib import Path

EXEC_EXT = {".php", ".phtml", ".pht", ".php3", ".php4", ".php5", ".php7", ".php8",
            ".phar", ".inc", ".shtml", ".cgi", ".pl", ".py", ".sh", ".asp", ".aspx", ".jsp"}
CONFIG_NAMES = {".htaccess", ".user.ini", "php.ini", "configuration.php", "web.config"}
UPLOAD_DIRS = ("images/", "media/", "tmp/", "cache/", "uploads/", "files/")
IMAGE_EXT = {".jpg", ".jpeg", ".png", ".gif", ".webp", ".svg", ".ico", ".bmp"}

PATTERNS = [
    # (Regex, Bezeichnung, Stufe)
    (r"eval\s*\(\s*(base64_decode|gzinflate|gzuncompress|str_rot13|strrev|hex2bin)", "eval mit Dekodierung", "hoch"),
    (r"(gzinflate|gzuncompress)\s*\(\s*base64_decode", "komprimierter Base64-Code", "hoch"),
    (r"\b(assert|eval)\s*\(\s*\$_(POST|GET|REQUEST|COOKIE|SERVER)", "führt Benutzereingaben aus", "hoch"),
    (r"\b(system|shell_exec|passthru|exec|popen|proc_open)\s*\(\s*\$_(POST|GET|REQUEST|COOKIE)", "Shell-Befehl aus Eingabe", "hoch"),
    (r"preg_replace\s*\(\s*['\"].{0,40}/e['\"]", "preg_replace /e", "hoch"),
    (r"(\\x[0-9a-fA-F]{2}){20,}", "Hex-verschleierter Code", "hoch"),
    (r"(WSO|b374k|c99shell|r57shell|FilesMan|IndoXploit|alfa\s*shell)", "bekannte Webshell-Signatur", "hoch"),
    (r"@?\$_(POST|GET|REQUEST|COOKIE)\s*\[[^\]]+\]\s*\(", "Funktionsaufruf aus Eingabe", "hoch"),
    (r"(auto_prepend_file|auto_append_file)", "PHP-Prepend/Append", "hoch"),
    (r"\b(shell_exec|passthru|proc_open|popen)\s*\(", "Shell-Funktion", "mittel"),
    (r"create_function\s*\(", "create_function", "mittel"),
    (r"move_uploaded_file\s*\(", "Datei-Upload", "mittel"),
    (r"\$\w+\s*=\s*['\"][A-Za-z0-9+/=]{400,}['\"]", "langer Base64-Block", "mittel"),
    (r"fsockopen\s*\(", "Netzwerkzugriff", "mittel"),
]
_COMPILED = [(re.compile(p, re.I | re.S), label, lvl) for p, label, lvl in PATTERNS]

LEVELS = {"hoch": 3, "mittel": 2, "niedrig": 1}


def assess(path: str, kind: str, workdir: Path) -> dict:
    p = path.lower()
    name = p.rsplit("/", 1)[-1]
    ext = "." + name.rsplit(".", 1)[-1] if "." in name else ""
    reasons: list[str] = []
    level = "niedrig"

    def bump(lvl, why):
        nonlocal level
        reasons.append(why)
        if LEVELS[lvl] > LEVELS[level]:
            level = lvl

    is_exec = ext in EXEC_EXT or any(f".{e}." in name for e in ("php", "phtml", "phar"))
    if is_exec:
        bump("mittel", "ausführbarer Dateityp")
        if kind == "neu":
            bump("mittel", "neue Skriptdatei")
        if p.startswith(UPLOAD_DIRS) or "/images/" in p or "/tmp/" in p:
            bump("hoch", "Skript in Upload-/Bildordner")
    if name in CONFIG_NAMES:
        bump("hoch" if name != "configuration.php" else "mittel", "Server-/Konfigurationsdatei")
    if "com_jce" in p or "/jce/" in p:
        if is_exec:
            bump("hoch", "Datei im JCE-Bereich")

    if kind != "gelöscht":
        f = workdir / path
        try:
            data = f.read_bytes()[:2_000_000] if f.is_file() else b""
        except OSError:
            data = b""
        if data:
            if ext in IMAGE_EXT and re.search(rb"<\?php\s|<\?=\s*[$@]", data, re.I):
                bump("hoch", "PHP-Code in Bilddatei")
            if is_exec or name in CONFIG_NAMES or ext in {".js", ".html", ".htm", ".txt", ".ico"}:
                text = data.decode("latin-1")
                for rx, label, lvl in _COMPILED:
                    if rx.search(text):
                        bump(lvl, f"Muster: {label}")
            if ext in {".js", ".html", ".htm"} and re.search(rb"<script[^>]+src=['\"]?https?://", data, re.I):
                reasons.append("lädt externes Skript")

    return {"level": level, "reasons": reasons, "suspicious": level == "hoch"}


def scan_tree(workdir: Path, max_files: int = 100_000) -> list[dict]:
    """Erstprüfung: alle Skripte des aktuellen Stands bewerten."""
    hits = []
    for i, f in enumerate(workdir.rglob("*")):
        if i > max_files:
            break
        if not f.is_file():
            continue
        rel = f.relative_to(workdir).as_posix()
        r = assess(rel, "neu", workdir)
        if r["level"] == "hoch":
            hits.append({"path": rel, "kind": "Bestand", **r})
    return hits

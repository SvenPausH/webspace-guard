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
    (r"@?\$_(POST|GET|REQUEST|COOKIE)\s*\[[^\]]+\]\s*\(", "Funktionsaufruf aus Eingabe", "hoch"),
    (r"(auto_prepend_file|auto_append_file)", "PHP-Prepend/Append", "hoch"),
    (r"\b(shell_exec|passthru|proc_open|popen)\s*\(", "Shell-Funktion", "mittel"),
    (r"create_function\s*\(", "create_function", "mittel"),
    (r"move_uploaded_file\s*\(", "Datei-Upload", "mittel"),
    (r"\$\w+\s*=\s*['\"][A-Za-z0-9+/=]{400,}['\"]", "langer Base64-Block", "mittel"),
    (r"fsockopen\s*\(", "Netzwerkzugriff", "mittel"),
]
_COMPILED = [(re.compile(p, re.I | re.S), label, lvl) for p, label, lvl in PATTERNS]
# Signaturen bewusst ohne re.I und mit Wortgrenzen ("WSO" passte sonst auf "$rowsOffset")
_COMPILED += [
    (re.compile(r"\b(b374k|c99shell|r57shell|FilesMan|IndoXploit|AlfaShell|Alfa Shell)\b|\bWSO\s?[0-9]\.[0-9]"),
     "bekannte Webshell-Signatur", "hoch"),
]
# Server-Konfiguration: PHP-Ausführung für fremde Endungen oder vorgeschalteter Code
_CONFIG_RX = [
    (re.compile(r"(AddType|AddHandler|SetHandler|ForceType)[^\n]*(php|x-httpd)[^\n]*", re.I), "PHP-Handler gesetzt"),
    (re.compile(r"(auto_prepend_file|auto_append_file)\s*=?\s*\S+", re.I), "PHP-Prepend/Append"),
    (re.compile(r"RewriteRule[^\n]*https?://(?![^\s]*\{HTTP_HOST\})", re.I), "Weiterleitung auf fremde Seite"),
]


_HEX_RUN = re.compile(r"(?:\\x[0-9a-fA-F]{2}){4,}")
_HEX_BAD = re.compile(rb"eval|assert|base64_decode|gzinflate|gzuncompress|str_rot13|create_function|"
                      rb"shell_exec|passthru|system|proc_open|popen|\$_(POST|GET|REQUEST|COOKIE)|"
                      rb"file_put_contents|move_uploaded_file|curl_exec|fsockopen", re.I)


def _hex_finding(text: str) -> str | None:
    """Hex-Strings sind in Bibliotheken normal (Kryptokonstanten, Zeichentabellen).
    Verdächtig wird es erst, wenn dekodiert ein gefährlicher Funktionsname herauskommt."""
    for m in _HEX_RUN.finditer(text):
        decoded = bytes.fromhex(m.group(0).replace("\\x", ""))
        bad = _HEX_BAD.search(decoded)
        if bad:
            return bad.group(0).decode(errors="replace")
    return None


def _trivial_placeholder(name: str, data: bytes) -> bool:
    """index.php-Platzhalter ("Silence is golden", die/exit) gegen Verzeichnisauflistung."""
    if name != "index.php" or len(data) > 600:
        return False
    text = re.sub(rb"/\*.*?\*/|//[^\n]*|#[^\n]*", b"", data, flags=re.S)
    return not re.search(rb"\b(eval|assert|base64|include|require|system|exec|echo|print|file_|curl|\$_)\b",
                         text, re.I)


def _excerpt(m: re.Match) -> str:
    t = re.sub(r"\s+", " ", m.group(0))[:40]
    return f" („{t}“)"

LEVELS = {"hoch": 3, "mittel": 2, "niedrig": 1}


def assess(path: str, kind: str, workdir: Path) -> dict:
    """kind: neu | geändert | gelöscht | Bestand (Erstprüfung: nur inhaltliche Befunde zählen)"""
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

    bestand = kind == "Bestand"
    is_exec = ext in EXEC_EXT or any(f".{e}." in name for e in ("php", "phtml", "phar"))
    if is_exec:
        if not bestand:
            bump("mittel", "ausführbarer Dateityp")
        if kind == "neu":
            bump("mittel", "neue Skriptdatei")
        if p.startswith(UPLOAD_DIRS):
            try:
                head = (workdir / path).read_bytes()[:700] if kind != "gelöscht" else b""
            except OSError:
                head = b""
            if not _trivial_placeholder(name, head):
                bump("hoch", "Skript in Upload-/Bildordner")
        if any(f".{e}." in name for e in ("php", "phtml", "phar")) and ext not in EXEC_EXT:
            bump("hoch", "doppelte Endung")
    if name in CONFIG_NAMES and not bestand:
        bump("hoch" if name in (".htaccess", ".user.ini", "php.ini") else "mittel", "Server-/Konfigurationsdatei")
    if ("com_jce" in p or "/jce/" in p) and is_exec and not bestand:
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
                hx = _hex_finding(text)
                if hx:
                    bump("hoch", f"Hex-verschleierter Code (enthält „{hx}“)")
                for rx, label, lvl in _COMPILED:
                    m = rx.search(text)
                    if m:
                        bump(lvl, f"Muster: {label}{_excerpt(m)}")
                if name in CONFIG_NAMES and name != "configuration.php":
                    for rx, label in _CONFIG_RX:
                        m = rx.search(text)
                        if m:
                            # Joomla-eigene Regel "AddType ... .php" für echte PHP-Dateien ist normal
                            if label == "PHP-Handler gesetzt" and not re.search(
                                    r"\.(jpe?g|png|gif|ico|txt|html?|css|js|svg|webp)\b", m.group(0), re.I):
                                continue
                            bump("hoch", f"{label}{_excerpt(m)}")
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
        r = assess(rel, "Bestand", workdir)
        if r["level"] == "hoch":
            hits.append({"path": rel, "kind": "Bestand", **r})
    return hits

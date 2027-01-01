# prod_extras.py — hooks production + prompt RE-AGENT + CHAT_SYSTEM cho bot.py 4.1
from __future__ import annotations
import asyncio, json, logging, os, signal, sqlite3, sys, threading, traceback
from logging.handlers import RotatingFileHandler
from pathlib import Path
from typing import List, Optional

log = logging.getLogger("prod")

# ── Prompt: đã chuyển sang prompts.py (2.2 · P3-1) ─────────────────────────
# Giữ re-export để code cũ / script ngoài vẫn chạy y như trước.
try:
    from prompts import (  # noqa: F401
        PROMPT_CORE,
        CODEFACTORY_PART,
        CHAT_SYSTEM,
        AGENT_SYSTEM,
        build_agent_prompt,
    )
except Exception:  # pragma: no cover - prompts.py thiếu thì vẫn không chết bot
    PROMPT_CORE = ""
    CODEFACTORY_PART = ""
    AGENT_SYSTEM = ""

    CHAT_SYSTEM = (
        "Bạn là V89 — kỹ sư phần mềm kiêm reverse engineer, trả lời tiếng Việt, "
        "ngắn gọn, thực dụng, đưa code khi cần."
    )

    def build_agent_prompt(uses_format: bool = True) -> str:
        return ""


# ── Persistence ─────────────────────────────────────────────────────────────
class PersistentDict(dict):
    """dict lưu SQLite — restart Render không mất USER_FILES / LAST_RESULT."""

    def __init__(self, name: str):
        super().__init__()
        ws = os.getenv("WORKSPACE", ".")
        Path(ws).mkdir(parents=True, exist_ok=True)
        self._name = name
        path = os.getenv("STATE_DB", os.path.join(ws, "state.db"))
        self._lock = threading.RLock()
        self._c = sqlite3.connect(path, check_same_thread=False)
        self._c.execute(
            "CREATE TABLE IF NOT EXISTS kv_dict(name TEXT, k TEXT, v TEXT, PRIMARY KEY(name,k))")
        self._c.commit()
        for k, v in self._c.execute("SELECT k,v FROM kv_dict WHERE name=?", (name,)):
            try:
                kk = int(k) if isinstance(k, str) and k.lstrip("-").isdigit() else k
                super().__setitem__(kk, json.loads(v))
            except Exception:
                pass

    def _save(self, k):
        with self._lock:
            self._c.execute(
                "INSERT INTO kv_dict(name,k,v) VALUES(?,?,?) "
                "ON CONFLICT(name,k) DO UPDATE SET v=excluded.v",
                (self._name, str(k),
                 json.dumps(super().get(k), ensure_ascii=False, default=str)))
            self._c.commit()

    def _del(self, k):
        with self._lock:
            self._c.execute("DELETE FROM kv_dict WHERE name=? AND k=?", (self._name, str(k)))
            self._c.commit()

    def __setitem__(self, k, v):
        super().__setitem__(k, v)
        self._save(k)

    def __delitem__(self, k):
        super().__delitem__(k)
        self._del(k)

    def get(self, k, default=None):
        try:
            return self[k]
        except KeyError:
            return default

    def pop(self, k, *a):
        if k in self:
            v = self[k]
            del self[k]
            return v
        if a:
            return a[0]
        raise KeyError(k)

    def setdefault(self, k, d=None):
        if k not in self:
            self[k] = d
        return self[k]

    def update(self, *a, **kw):
        for k, v in dict(*a, **kw).items():
            self[k] = v


# ── Production hooks ────────────────────────────────────────────────────────
def setup_crash_log() -> None:
    ws = os.getenv("WORKSPACE", ".")
    Path(ws).mkdir(parents=True, exist_ok=True)
    root = logging.getLogger()
    if not any(isinstance(h, RotatingFileHandler) for h in root.handlers):
        h = RotatingFileHandler(os.path.join(ws, "crash.log"),
                                maxBytes=5 * 1024 * 1024, backupCount=5, encoding="utf-8")
        h.setFormatter(logging.Formatter("%(asctime)s | %(levelname)s | %(name)s | %(message)s"))
        root.addHandler(h)
    sys.excepthook = lambda t, e, tb: log.error(
        "UNCAUGHT:\n%s", "".join(traceback.format_exception(t, e, tb)))


def install_http_retry() -> None:
    delays = (5, 15, 45)
    try:
        import httpx
        orig = httpx.AsyncClient.request
        async def patched(self, method, url, *a, **kw):
            try:
                t = self.timeout
                tv = float(getattr(t, "read", t) if t is not None else 0) or 0.0
            except Exception:
                tv = 0.0
            short_timeout = 0 < tv < 60
            r = None
            for i in range(4):
                r = await orig(self, method, url, *a, **kw)
                if r.status_code in (429, 503) and i < 3 and not short_timeout:
                    d = delays[min(i, 2)]
                    log.warning("httpx %s -> %s, sleep %ss", url, r.status_code, d)
                    await asyncio.sleep(d)
                    continue
                return r
            return r
        httpx.AsyncClient.request = patched
    except Exception:
        pass
    try:
        import aiohttp
        orig = aiohttp.ClientSession._request
        async def patched(self, method, url, *a, **kw):
            r = None
            for i in range(4):
                r = await orig(self, method, url, *a, **kw)
                if r.status in (429, 503) and i < 3:
                    d = delays[min(i, 2)]
                    log.warning("aiohttp %s -> %s, sleep %ss", url, r.status, d)
                    r.release()
                    await asyncio.sleep(d)
                    continue
                return r
            return r
        aiohttp.ClientSession._request = patched
    except Exception:
        pass


def install_subprocess_guard() -> None:
    try:
        import asyncio.subprocess as asp
        sem = asyncio.Semaphore(int(os.getenv("MAX_HEAVY_TASKS", "2")))
        oc, ow = asp.Process.communicate, asp.Process.wait
        async def c(self, *a, **kw):
            async with sem:
                return await oc(self, *a, **kw)
        async def w(self, *a, **kw):
            async with sem:
                return await ow(self, *a, **kw)
        asp.Process.communicate, asp.Process.wait = c, w
    except Exception:
        pass


def install_shutdown() -> None:
    def _h(signum, frame):
        log.info("signal %s, exiting", signum)
    for s in (signal.SIGTERM, signal.SIGINT):
        try:
            signal.signal(s, _h)
        except Exception:
            pass


def load_dotenv(path: Optional[str] = None) -> List[str]:
    """Nạp .env vào os.environ mà KHÔNG cần python-dotenv.

    2.2 · P3-1: trước đây repo không có chỗ nào đọc .env, nên làm đúng như
    hướng dẫn (tạo .env, thêm key) mà bot vẫn báo "chưa có API key".
    Quy tắc: biến đã có trong môi trường thật (docker/CI) thì KHÔNG ghi đè.
    """
    candidates = [path] if path else [
        os.getenv("ENV_FILE"),
        os.path.join(os.getcwd(), ".env"),
        os.path.join(os.path.dirname(os.path.abspath(__file__)), ".env"),
    ]
    loaded: List[str] = []
    for cand in candidates:
        if not cand or not os.path.isfile(cand):
            continue
        try:
            with open(cand, "r", encoding="utf-8-sig", errors="replace") as fh:
                for raw in fh:
                    line = raw.strip()
                    if not line or line.startswith("#"):
                        continue
                    if line.lower().startswith("export "):
                        line = line[7:].lstrip()
                    if "=" not in line:
                        continue
                    key, _, val = line.partition("=")
                    key = key.strip()
                    if not key or not key.replace("_", "").isalnum():
                        continue
                    val = val.strip()
                    if len(val) >= 2 and val[0] == val[-1] and val[0] in "\"'":
                        val = val[1:-1]
                    else:
                        val = val.split(" #", 1)[0].rstrip()
                    if key not in os.environ:
                        os.environ[key] = val
                        loaded.append(key)
        except Exception as exc:  # noqa: BLE001
            log.warning("đọc %s lỗi: %s", cand, exc)
        break  # chỉ dùng file .env đầu tiên tìm thấy
    if loaded:
        log.info(".env nạp %d biến: %s", len(loaded), ", ".join(sorted(loaded)[:12]))
    return loaded


def bootstrap() -> None:
    load_dotenv()
    setup_crash_log()
    # P1-1: retry 429/503 kèm sleep 5+15+45s làm LLM call treo 65s trước khi
    # failover provider. bot.py đã có get_providers() failover — để nó làm việc.
    # P1-4: semaphore trong install_subprocess_guard bị giữ suốt communicate/wait
    # → 2 subprocess song song là deadlock. ash()/run_cmd đã có wait_for timeout.
    # Bỏ gọi 2 hàm này; function vẫn giữ trong file nếu ai cần.
    install_shutdown()
    log.info("prod_extras bootstrapped (no health server — bot.py đã có)")
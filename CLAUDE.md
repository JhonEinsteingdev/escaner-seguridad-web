# CLAUDE.md

This file provides guidance to Claude Code (claude.ai/code) when working with code in this repository.

## Running the server

```bash
# Recommended (avoids Windows port permission issues with 0.0.0.0)
python -m uvicorn main:app --host 127.0.0.1 --port 8080 --reload

# Then open: http://localhost:8080
```

## Architecture

Single-file FastAPI server (`main.py`) with a WebSocket endpoint that streams security test results in real time to a single-page dashboard (`static/index.html`).

**Request flow:**
1. Browser connects via WebSocket to `/ws/scan`
2. Client sends `{ url, tests: [...] }` JSON
3. Server iterates selected test IDs, calls each module's `run(url)` async generator
4. Each `yield level, msg` is forwarded as `{ type, msg, test }` JSON to the browser
5. Browser renders color-coded lines by type: `pass / fail / warn / info / error / header / done / finished`

**Available tests:** `rate_limit`, `security_headers`, `cors`, `ssl_tls`, `sqli_basic`, `xss_reflected`, `open_redirect`, `sensitive_paths`, `cookie_flags`, `http_methods`

**Adding a new test:**
1. Create `tests/my_test.py` with an `async def run(url: str)` that yields `(level, message)` tuples
2. Import it in `main.py` and add an entry to the `TESTS` dict with keys `name`, `fn`, `description`, `remediation`

**Test module contract:**
- Each module exposes only `async def run(url: str)` as an async generator
- Valid levels: `"pass"`, `"fail"`, `"warn"`, `"info"`, `"error"`
- Modules that need GET parameters check `parse_qs(urlparse(url).query)` and yield a `"warn"` if none are found

**TESTS dict schema** (in `main.py`):
```python
"test_id": {
    "name": "Display name",
    "fn": module.run,
    "description": "What this test detects and why it matters.",
    "remediation": "Step-by-step fix instructions.",
}
```

## Dependencies

```
fastapi, uvicorn, httpx, websockets, python-multipart
```

Install: `python -m pip install -r requirements.txt`

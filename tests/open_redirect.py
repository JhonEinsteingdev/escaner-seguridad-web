import httpx
from urllib.parse import urlparse, parse_qs, urlencode, urlunparse

REDIRECT_PARAMS = [
    "redirect", "redirect_uri", "redirect_url", "next", "url", "target",
    "return", "returnto", "return_url", "goto", "dest", "destination",
    "redir", "ref", "referer", "link", "forward",
]


async def run(url: str, evil_url: str = "https://evil-attacker.com"):
    yield "info", f"Probando Open Redirect en {url}..."
    yield "info", f"URL de redirección objetivo: {evil_url}"

    parsed = urlparse(url)
    existing_params = {k: v[0] for k, v in parse_qs(parsed.query, keep_blank_values=True).items()}

    tested = 0
    found = 0

    async with httpx.AsyncClient(timeout=10, follow_redirects=False) as client:
        for param in REDIRECT_PARAMS:
            test_params = dict(existing_params)
            test_params[param] = evil_url

            new_query = urlencode(test_params)
            test_url = urlunparse(parsed._replace(query=new_query))

            try:
                r = await client.get(test_url)
            except Exception:
                continue

            tested += 1
            location = r.headers.get("location", "")

            if r.status_code in (301, 302, 303, 307, 308) and evil_url in location:
                yield "fail", f"Open Redirect en ?{param}= → redirige a {location}"
                found += 1
            elif r.status_code in (301, 302, 303, 307, 308):
                pass

    yield "info", f"Parámetros probados: {tested}"

    if found == 0:
        yield "pass", "No se detectó Open Redirect en los parámetros comunes probados."
    else:
        yield "fail", f"{found} Open Redirect(s) detectados."

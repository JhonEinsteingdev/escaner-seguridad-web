import re
import httpx
from urllib.parse import urlparse, urljoin

# Patterns that indicate information leakage in response bodies
LEAK_PATTERNS = [
    (r'Traceback \(most recent call last\)',        "Python traceback"),
    (r'File "[^"]+\.py", line \d+',                "ruta de archivo Python"),
    (r'at \w+\.\w+\([A-Za-z]+\.java:\d+\)',        "stack trace Java"),
    (r'System\.Web\.HttpException',                "excepción .NET"),
    (r'Microsoft OLE DB Provider',                 "error OLE DB"),
    (r'<b>Fatal error</b>: .+? in <b>',           "error fatal PHP"),
    (r'Parse error: syntax error',                 "error de sintaxis PHP"),
    (r'Warning: .+? on line \d+',                  "warning PHP con línea"),
    (r'/var/www/[a-z]',                            "ruta /var/www en respuesta"),
    (r'C:\\[Ii]netpub',                            "ruta IIS expuesta"),
    (r'C:\\[Ww]indows\\',                          "ruta Windows expuesta"),
    (r'/home/[a-z]+/',                             "ruta /home/ expuesta"),
    (r'(192\.168\.|10\.\d+\.|172\.(1[6-9]|2\d|3[0-1])\.)', "IP privada en respuesta"),
    (r'(password|passwd|secret|api_key)\s*[:=]\s*["\']?\w{4,}', "credencial potencial"),
    (r'(mongodb|mysql|postgresql|redis|amqp)://\S+', "connection string expuesta"),
    (r'\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Z|a-z]{2,}\b', "dirección de email"),
]

LEAK_HEADERS = [
    ("x-debug-token",        "token de debug expuesto"),
    ("x-debug-token-link",   "enlace a profiler de debug"),
    ("x-runtime",            "tiempo de ejecución (revela tecnología)"),
    ("x-powered-by",         "tecnología del servidor"),
    ("x-aspnet-version",     "versión ASP.NET"),
    ("x-generator",          "generador CMS"),
    ("server",               "versión del servidor web"),
]

VERSION_PATTERN = re.compile(r'\bv?(\d+\.\d+[\.\d]*)\b')


async def run(url: str):
    yield "info", f"Probando divulgación de información en {url}..."

    parsed = urlparse(url)
    base = f"{parsed.scheme}://{parsed.netloc}"
    found = 0

    probes = [
        (url,                                      "GET petición normal",        "GET",  {}),
        (urljoin(base, "/zz_nonexistent_8829"),    "ruta inexistente (404)",     "GET",  {}),
        (url,                                      "Accept: text/xml (parser)",  "GET",  {"Accept": "text/xml"}),
        (url,                                      "POST sin body",              "POST", {"Content-Type": "application/json"}),
    ]

    async with httpx.AsyncClient(timeout=10, follow_redirects=True) as client:
        for target_url, label, method, extra_headers in probes:
            yield "info", f"--- Probando: {label} ---"
            try:
                r = await client.request(method, target_url, headers=extra_headers)
            except Exception as e:
                yield "info", f"Sin respuesta: {e}"
                continue

            yield "info", f"Status: {r.status_code} | Content-Type: {r.headers.get('content-type','?')[:60]}"

            # Check response body for leaks
            for pattern, desc in LEAK_PATTERNS:
                match = re.search(pattern, r.text, re.IGNORECASE)
                if match:
                    snippet = match.group(0)[:80].replace("\n", " ")
                    yield "fail", f"Fuga [{desc}]: …{snippet}…"
                    found += 1

            # Version strings in body
            versions = VERSION_PATTERN.findall(r.text)
            if versions and method == "GET" and r.status_code >= 400:
                unique_versions = list(dict.fromkeys(versions))[:5]
                yield "warn", f"Versiones en página de error: {', '.join(unique_versions)}"

            # Check headers for leaks
            for hdr, desc in LEAK_HEADERS:
                val = r.headers.get(hdr, "")
                if val:
                    yield "warn", f"Cabecera informativa → {hdr}: {val[:80]} ({desc})"

    # Check for debug endpoints
    debug_paths = ["/debug", "/phpinfo.php", "/_profiler", "/__clockwork", "/telescope"]
    yield "info", "Verificando endpoints de debug comunes..."
    async with httpx.AsyncClient(timeout=6, follow_redirects=False) as client:
        for path in debug_paths:
            try:
                r = await client.get(urljoin(base, path))
                if r.status_code == 200:
                    yield "fail", f"Endpoint de debug accesible: {path} → {r.status_code}"
                    found += 1
            except Exception:
                pass

    if found == 0:
        yield "pass", "No se detectó divulgación de información sensible en las respuestas."
    else:
        yield "fail", f"{found} caso(s) de divulgación de información detectados."

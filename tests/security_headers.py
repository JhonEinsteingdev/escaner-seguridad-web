import httpx

HEADERS_CHECKS = [
    ("Strict-Transport-Security", "HSTS — fuerza HTTPS", True),
    ("X-Frame-Options", "Protección contra Clickjacking", True),
    ("X-Content-Type-Options", "Previene MIME sniffing", True),
    ("Content-Security-Policy", "CSP — previene XSS e inyecciones", True),
    ("Referrer-Policy", "Controla info en cabecera Referer", False),
    ("Permissions-Policy", "Controla acceso a APIs del navegador", False),
    ("X-XSS-Protection", "Filtro XSS legacy (navegadores viejos)", False),
    ("Cross-Origin-Opener-Policy", "Aislamiento de proceso COOP", False),
    ("Cross-Origin-Resource-Policy", "CORP — limita acceso cross-origin", False),
]

LEAK_HEADERS = ["Server", "X-Powered-By", "X-AspNet-Version", "X-Generator"]


async def run(url: str):
    yield "info", f"Analizando cabeceras de seguridad en {url}..."

    try:
        async with httpx.AsyncClient(timeout=10, follow_redirects=True) as client:
            r = await client.get(url)
    except Exception as e:
        yield "error", f"No se pudo conectar: {e}"
        return

    headers = {k.lower(): v for k, v in r.headers.items()}
    yield "info", f"Código de respuesta: {r.status_code}"

    missing = 0
    for name, desc, critical in HEADERS_CHECKS:
        if name.lower() in headers:
            val = headers[name.lower()]
            yield "pass", f"{name}: {val[:80]}"
            if name == "Content-Security-Policy" and "unsafe-inline" in val:
                yield "warn", "  CSP contiene 'unsafe-inline' — reduce protección contra XSS."
            if name == "Strict-Transport-Security" and "max-age=0" in val:
                yield "warn", "  HSTS con max-age=0 — efectivamente deshabilitado."
        else:
            level = "fail" if critical else "warn"
            yield level, f"FALTA {name} — {desc}"
            missing += 1

    yield "info", "--- Cabeceras que revelan tecnología ---"
    for leak in LEAK_HEADERS:
        if leak.lower() in headers:
            yield "warn", f"Información expuesta → {leak}: {headers[leak.lower()]}"

    if missing == 0:
        yield "pass", "Todas las cabeceras críticas están presentes."
    else:
        yield "fail", f"{missing} cabeceras de seguridad faltantes."

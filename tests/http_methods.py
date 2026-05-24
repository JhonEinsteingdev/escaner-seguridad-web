import httpx

DANGEROUS = {
    "TRACE": "permite Cross-Site Tracing (XST) — roba cabeceras de autenticación via XSS",
    "PUT": "puede permitir subida de archivos arbitrarios al servidor",
    "DELETE": "puede eliminar recursos del servidor",
    "CONNECT": "puede usarse para tunelizar tráfico a través del servidor",
    "PATCH": "modificación parcial de recursos — debe estar restringido",
}

SAFE = {"GET", "POST", "HEAD", "OPTIONS"}


async def run(url: str):
    yield "info", f"Probando métodos HTTP en {url}..."

    # OPTIONS primero para ver qué anuncia el servidor
    try:
        async with httpx.AsyncClient(timeout=10, follow_redirects=False) as client:
            options_r = await client.options(url)
        allow = options_r.headers.get("allow", "") or options_r.headers.get("Allow", "")
        if allow:
            yield "info", f"Cabecera Allow (OPTIONS): {allow}"
            announced = {m.strip().upper() for m in allow.split(",")}
            dangerous_announced = announced & set(DANGEROUS)
            if dangerous_announced:
                yield "warn", f"El servidor anuncia métodos peligrosos: {', '.join(dangerous_announced)}"
        else:
            yield "info", "Servidor no devuelve cabecera Allow en OPTIONS."
    except Exception as e:
        yield "info", f"OPTIONS no disponible: {e}"

    # Probar cada método peligroso directamente
    issues = 0
    async with httpx.AsyncClient(timeout=10, follow_redirects=False) as client:
        for method, desc in DANGEROUS.items():
            try:
                r = await client.request(method, url)
                status = r.status_code

                if status in (200, 201, 204):
                    yield "fail", f"{method} → {status} ACEPTADO — {desc}"
                    issues += 1
                elif status in (301, 302, 307, 308):
                    yield "warn", f"{method} → {status} redirige (puede estar disponible en el destino)."
                elif status in (401, 403):
                    yield "pass", f"{method} → {status} bloqueado (requiere auth/prohibido)."
                elif status == 405:
                    yield "pass", f"{method} → 405 Method Not Allowed — correctamente rechazado."
                elif status == 501:
                    yield "pass", f"{method} → 501 Not Implemented — no soportado."
                else:
                    yield "info", f"{method} → {status}"
            except Exception as e:
                yield "info", f"{method} → error de conexión: {e}"

    # TRACE especial: verificar si refleja el body
    try:
        async with httpx.AsyncClient(timeout=10, follow_redirects=False) as client:
            r = await client.request("TRACE", url, headers={"X-Probe": "xst-test-12345"})
            if "xst-test-12345" in r.text:
                yield "fail", "TRACE refleja cabeceras en el body — Cross-Site Tracing (XST) confirmado."
                issues += 1
    except Exception:
        pass

    if issues == 0:
        yield "pass", "No se detectaron métodos HTTP peligrosos activos."
    else:
        yield "fail", f"{issues} método(s) peligroso(s) activos."

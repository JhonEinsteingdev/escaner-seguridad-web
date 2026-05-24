import httpx

NULL_ORIGIN = "null"


async def run(url: str, custom_origin: str = "https://evil-attacker.com"):
    yield "info", f"Probando configuración CORS en {url}..."
    yield "info", f"Origen de ataque configurado: {custom_origin}"

    tests = [
        (custom_origin, "origen externo malicioso"),
        (NULL_ORIGIN, "origen 'null' (iframes sandboxed)"),
    ]

    for origin, label in tests:
        yield "info", f"Enviando Origin: {origin} ({label})"
        try:
            async with httpx.AsyncClient(timeout=10, follow_redirects=True) as client:
                r = await client.get(url, headers={"Origin": origin})
        except Exception as e:
            yield "error", f"Error de conexión: {e}"
            continue

        acao = r.headers.get("access-control-allow-origin", "")
        acac = r.headers.get("access-control-allow-credentials", "")
        acam = r.headers.get("access-control-allow-methods", "")

        if acao == "*":
            yield "warn", "ACAO: * (wildcard) — permite cualquier origen leer respuestas públicas."
        elif acao == origin:
            yield "fail", f"ACAO refleja origen arbitrario: {acao}"
            if acac.lower() == "true":
                yield "fail", "CRÍTICO: ACAO refleja origen + ACAC: true — permite robo de sesión autenticada."
        elif acao:
            yield "pass", f"ACAO responde con origen fijo permitido: {acao}"
        else:
            yield "pass", f"Sin cabecera ACAO para origen {label} — CORS correctamente restringido."

        if acam:
            yield "info", f"Métodos permitidos: {acam}"

    yield "info", "Probando preflight OPTIONS..."
    try:
        async with httpx.AsyncClient(timeout=10) as client:
            r = await client.options(
                url,
                headers={
                    "Origin": custom_origin,
                    "Access-Control-Request-Method": "POST",
                    "Access-Control-Request-Headers": "Authorization",
                },
            )
        acao = r.headers.get("access-control-allow-origin", "")
        acah = r.headers.get("access-control-allow-headers", "")
        yield "info", f"Preflight status: {r.status_code} | ACAO: {acao or 'ninguno'} | ACAH: {acah or 'ninguno'}"
    except Exception as e:
        yield "info", f"Preflight no disponible: {e}"

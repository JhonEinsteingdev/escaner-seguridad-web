import httpx


async def run(url: str):
    yield "info", f"Analizando flags de seguridad en cookies de {url}..."

    try:
        async with httpx.AsyncClient(timeout=10, follow_redirects=True) as client:
            r = await client.get(url)
    except Exception as e:
        yield "error", f"No se pudo conectar: {e}"
        return

    raw_cookies = r.headers.get_list("set-cookie") if hasattr(r.headers, "get_list") else []
    if not raw_cookies:
        # httpx stores multiple headers; iterate items
        raw_cookies = [v for k, v in r.headers.multi_items() if k.lower() == "set-cookie"]

    if not raw_cookies:
        yield "info", "No se encontraron cookies en la respuesta (Set-Cookie ausente)."
        return

    yield "info", f"{len(raw_cookies)} cookie(s) encontrada(s)."
    issues = 0

    for raw in raw_cookies:
        parts = [p.strip() for p in raw.split(";")]
        name = parts[0].split("=")[0].strip()
        flags = [p.lower() for p in parts[1:]]
        flags_raw = [p for p in parts[1:]]

        yield "info", f"--- Cookie: {name} ---"

        has_httponly = any(f == "httponly" for f in flags)
        has_secure = any(f == "secure" for f in flags)
        samesite = next((f for f in flags_raw if f.lower().startswith("samesite")), None)
        has_samesite = samesite is not None

        if has_httponly:
            yield "pass", "HttpOnly: presente — no accesible desde JavaScript."
        else:
            yield "fail", "HttpOnly: AUSENTE — la cookie puede ser robada via XSS."
            issues += 1

        if has_secure:
            yield "pass", "Secure: presente — solo se envía por HTTPS."
        else:
            yield "fail", "Secure: AUSENTE — la cookie viaja en texto plano por HTTP."
            issues += 1

        if has_samesite:
            val = samesite.split("=")[-1].strip().lower() if "=" in samesite else ""
            if val == "strict":
                yield "pass", f"SameSite=Strict — máxima protección CSRF."
            elif val == "lax":
                yield "pass", f"SameSite=Lax — protección CSRF en la mayoría de casos."
            elif val == "none":
                if has_secure:
                    yield "warn", "SameSite=None con Secure — permite cross-site (necesario en algunos flujos OAuth)."
                else:
                    yield "fail", "SameSite=None sin Secure — configuración inválida y vulnerable."
                    issues += 1
        else:
            yield "warn", "SameSite: AUSENTE — el navegador aplica Lax por defecto en Chrome, pero es mejor declararlo explícitamente."

        # Check for overly broad domain
        domain = next((p for p in flags_raw if p.lower().startswith("domain=")), None)
        if domain:
            d = domain.split("=")[-1].strip()
            if d.startswith("."):
                yield "warn", f"Domain={d} — la cookie es válida para todos los subdominios."

        # Check short expiry / session cookie
        expires = next((p for p in flags_raw if p.lower().startswith("expires") or p.lower().startswith("max-age")), None)
        if not expires:
            yield "info", "Cookie de sesión (sin Expires/Max-Age) — se elimina al cerrar el navegador."

    if issues == 0:
        yield "pass", "Todas las cookies tienen flags de seguridad correctas."
    else:
        yield "fail", f"{issues} problema(s) de configuración de cookies detectados."

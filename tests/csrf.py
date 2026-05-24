import re
import httpx

# Common CSRF token field names
CSRF_NAMES = [
    "csrf_token", "csrf", "_csrf", "_token", "csrfmiddlewaretoken",
    "__requestverificationtoken", "authenticity_token", "_csrf_token",
    "xsrf_token", "_xsrf", "anti_csrf", "form_token", "nonce",
]

# Meta tag names
CSRF_META_NAMES = [
    "csrf-token", "csrf_token", "_csrf", "x-csrf-token",
]


def find_forms(html: str):
    """Return list of (action, method, has_csrf_field, field_names) for each form."""
    forms = []
    for form_match in re.finditer(r'<form[^>]*>(.*?)</form>', html, re.IGNORECASE | re.DOTALL):
        form_html = form_match.group(0)
        action_m = re.search(r'action=["\']([^"\']*)["\']', form_html, re.IGNORECASE)
        method_m = re.search(r'method=["\']([^"\']*)["\']', form_html, re.IGNORECASE)
        method = (method_m.group(1) if method_m else "get").lower()

        # Find all input names
        names = [m.lower() for m in re.findall(r'<input[^>]+name=["\']([^"\']+)["\']', form_html, re.IGNORECASE)]
        has_csrf = any(n in CSRF_NAMES for n in names)
        forms.append({
            "action": action_m.group(1) if action_m else "",
            "method": method,
            "has_csrf": has_csrf,
            "fields": names,
        })
    return forms


def find_csrf_meta(html: str):
    for name in CSRF_META_NAMES:
        if re.search(rf'<meta[^>]+name=["\']({re.escape(name)})["\']', html, re.IGNORECASE):
            return name
    return None


async def run(url: str):
    yield "info", f"Analizando protección CSRF en {url}..."

    try:
        async with httpx.AsyncClient(timeout=10, follow_redirects=True) as client:
            r = await client.get(url)
    except Exception as e:
        yield "error", f"No se pudo obtener la página: {e}"
        return

    content_type = r.headers.get("content-type", "")
    if "text/html" not in content_type:
        yield "warn", f"La respuesta no es HTML ({content_type}) — CSRF aplica principalmente a formularios."

    html = r.text
    forms = find_forms(html)
    post_forms = [f for f in forms if f["method"] == "post"]

    yield "info", f"Formularios encontrados: {len(forms)} total, {len(post_forms)} con método POST."

    if not post_forms:
        yield "info", "Sin formularios POST — verificando otros indicadores CSRF..."

    csrf_meta = find_csrf_meta(html)
    if csrf_meta:
        yield "pass", f"Meta tag CSRF encontrado: <meta name='{csrf_meta}'> — JS puede leer el token."

    # Analyse Vary header
    vary = r.headers.get("vary", "")
    if "cookie" in vary.lower():
        yield "pass", "Cabecera Vary: Cookie presente — el servidor diferencia respuestas por sesión."

    issues = 0
    for i, form in enumerate(post_forms, 1):
        yield "info", f"--- Form #{i}: action='{form['action'] or '(misma URL)'}' ---"
        if form["has_csrf"]:
            token_field = next(n for n in form["fields"] if n in CSRF_NAMES)
            yield "pass", f"Token CSRF encontrado en el formulario: campo '{token_field}'."
        else:
            yield "fail", f"Form #{i} POST sin token CSRF detectado. Campos: {form['fields'] or '(ninguno)'}."
            issues += 1

    # Try POST without Origin/Referer and see if accepted
    yield "info", "Probando POST sin Origin/Referer para verificar validación server-side..."
    try:
        async with httpx.AsyncClient(timeout=10, follow_redirects=False) as client:
            headers = {
                "Content-Type": "application/x-www-form-urlencoded",
                "User-Agent": "Mozilla/5.0",
            }
            r_post = await client.post(url, content="test=1", headers=headers)
        status = r_post.status_code
        if status in (200, 201):
            yield "warn", f"POST sin Origin/Referer aceptado ({status}) — servidor puede no validar origen."
        elif status in (403, 422, 419):
            yield "pass", f"POST sin Origin/Referer rechazado ({status}) — validación activa."
        else:
            yield "info", f"POST sin Origin/Referer respondió {status}."
    except Exception as e:
        yield "info", f"No se pudo probar POST: {e}"

    # Check SameSite on cookies (summary)
    cookies_no_samesite = []
    for k, v in r.headers.multi_items():
        if k.lower() == "set-cookie":
            name = v.split("=")[0].strip()
            if "samesite" not in v.lower():
                cookies_no_samesite.append(name)
    if cookies_no_samesite:
        yield "warn", f"Cookies sin SameSite (riesgo CSRF adicional): {', '.join(cookies_no_samesite)}"

    if issues == 0:
        yield "pass", "Protección CSRF detectada en todos los formularios POST analizados."
    else:
        yield "fail", f"{issues} formulario(s) POST sin token CSRF detectado."

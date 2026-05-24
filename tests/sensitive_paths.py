import asyncio
import httpx
from urllib.parse import urljoin

PATHS = [
    # Admin panels
    ("/admin", "Panel de administración"),
    ("/admin/", "Panel de administración"),
    ("/administrator", "Panel de administración"),
    ("/wp-admin/", "WordPress admin"),
    ("/phpmyadmin/", "phpMyAdmin"),
    ("/phpmyadmin", "phpMyAdmin"),
    # Backups & config
    ("/.env", "Variables de entorno"),
    ("/.env.local", "Variables de entorno local"),
    ("/.env.production", "Variables de entorno producción"),
    ("/config.php", "Configuración PHP"),
    ("/config.json", "Configuración JSON"),
    ("/database.yml", "Configuración base de datos"),
    ("/wp-config.php", "Config WordPress"),
    ("/web.config", "Config IIS"),
    # Version control
    ("/.git/HEAD", "Repositorio Git expuesto"),
    ("/.git/config", "Config Git expuesto"),
    ("/.svn/entries", "Repositorio SVN expuesto"),
    # Debug / info
    ("/phpinfo.php", "phpinfo()"),
    ("/info.php", "phpinfo()"),
    ("/debug", "Endpoint de debug"),
    ("/actuator", "Spring Boot Actuator"),
    ("/actuator/health", "Spring Boot health"),
    ("/actuator/env", "Spring Boot env (credenciales)"),
    # Logs & backups
    ("/error.log", "Log de errores"),
    ("/access.log", "Log de acceso"),
    ("/backup.zip", "Backup ZIP"),
    ("/backup.sql", "Backup SQL"),
    ("/dump.sql", "Dump SQL"),
    # API
    ("/api/v1/users", "Listado de usuarios API"),
    ("/api/users", "Listado de usuarios API"),
    ("/swagger-ui.html", "Swagger UI"),
    ("/swagger-ui/", "Swagger UI"),
    ("/openapi.json", "OpenAPI spec"),
    ("/api-docs", "API docs"),
    # Robots & sitemap
    ("/robots.txt", "robots.txt"),
    ("/sitemap.xml", "Sitemap"),
]

INTERESTING_CODES = {200, 201, 301, 302, 403}


async def run(url: str):
    yield "info", f"Buscando rutas sensibles en {url}..."

    base = url.rstrip("/")
    found = []

    async with httpx.AsyncClient(timeout=8, follow_redirects=False) as client:
        semaphore = asyncio.Semaphore(10)

        async def check(path, desc):
            async with semaphore:
                target = urljoin(base + "/", path.lstrip("/"))
                try:
                    r = await client.get(target)
                    return path, desc, r.status_code, len(r.text)
                except Exception:
                    return path, desc, None, 0

        tasks = [check(p, d) for p, d in PATHS]
        results = await asyncio.gather(*tasks)

    for path, desc, status, size in results:
        if status is None:
            continue
        if status == 200:
            yield "fail", f"ENCONTRADO ({status}) → {path} — {desc} [{size} bytes]"
            found.append(path)
        elif status == 403:
            yield "warn", f"ACCESO DENEGADO ({status}) → {path} — {desc} (existe pero restringido)"
            found.append(path)
        elif status in (301, 302):
            yield "info", f"REDIRECCIÓN ({status}) → {path} — {desc}"

    if not found:
        yield "pass", "No se encontraron rutas sensibles accesibles."
    else:
        yield "fail", f"{len(found)} rutas sensibles detectadas."

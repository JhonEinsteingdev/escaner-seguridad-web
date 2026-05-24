import asyncio
from pathlib import Path
from fastapi import FastAPI, WebSocket, WebSocketDisconnect
from fastapi.responses import HTMLResponse, FileResponse
from fastapi.staticfiles import StaticFiles

from tests import (
    rate_limit, security_headers, cors, ssl_tls,
    sqli_basic, xss_reflected, open_redirect,
    sensitive_paths, cookie_flags, http_methods,
    path_traversal, cmd_injection, csrf, info_disclosure,
)

app = FastAPI(title="Security Scanner Dashboard")

STATIC_DIR = Path(__file__).parent / "static"
app.mount("/static", StaticFiles(directory=STATIC_DIR), name="static")

TESTS = {
    "rate_limit": {
        "name": "Rate Limiting",
        "fn": rate_limit.run,
        "description": (
            "Detecta si el servidor limita el número de peticiones por cliente en un período de tiempo. "
            "Sin rate limiting un atacante puede realizar fuerza bruta sobre contraseñas, "
            "hacer scraping masivo o saturar el servidor (DoS)."
        ),
        "remediation": (
            "• Implementar rate limiting a nivel de servidor: nginx limit_req_zone, "
            "express-rate-limit, Django Ratelimit, o WAF/CDN (Cloudflare, AWS WAF).\n"
            "• Responder con HTTP 429 y cabecera Retry-After.\n"
            "• Combinar con CAPTCHA en endpoints críticos (login, registro, recuperación de contraseña).\n"
            "• Aplicar límites por IP y también por cuenta de usuario."
        ),
        "params": [
            {
                "id": "requests_count",
                "label": "Número de peticiones",
                "type": "range",
                "default": 30,
                "min": 5,
                "max": 300,
                "step": 5,
                "help": "Total de requests a enviar al endpoint",
            },
            {
                "id": "concurrency",
                "label": "Concurrencia (peticiones simultáneas)",
                "type": "range",
                "default": 10,
                "min": 1,
                "max": 50,
                "step": 1,
                "help": "Cuántas peticiones se envían al mismo tiempo",
            },
        ],
    },
    "security_headers": {
        "name": "Security Headers",
        "fn": security_headers.run,
        "description": (
            "Verifica la presencia de cabeceras HTTP que el navegador usa para proteger al usuario. "
            "Su ausencia habilita ataques como XSS, clickjacking, MIME sniffing, downgrade HTTP y "
            "filtración de información sobre la tecnología del servidor."
        ),
        "remediation": (
            "• Strict-Transport-Security: max-age=31536000; includeSubDomains; preload\n"
            "• Content-Security-Policy: política estricta que bloquee inline scripts.\n"
            "• X-Frame-Options: DENY (o usar CSP frame-ancestors).\n"
            "• X-Content-Type-Options: nosniff\n"
            "• Referrer-Policy: strict-origin-when-cross-origin\n"
            "• Eliminar Server y X-Powered-By para no revelar tecnología.\n"
            "• Validar en: securityheaders.com"
        ),
        "params": [],
    },
    "cors": {
        "name": "CORS Misconfiguration",
        "fn": cors.run,
        "description": (
            "Comprueba si el servidor refleja orígenes arbitrarios en Access-Control-Allow-Origin, "
            "lo que permite que sitios maliciosos lean respuestas autenticadas de la API mediante "
            "peticiones cross-origin con credenciales del usuario víctima."
        ),
        "remediation": (
            "• Mantener una whitelist explícita de orígenes permitidos en el servidor.\n"
            "• Nunca combinar ACAO: * con Access-Control-Allow-Credentials: true.\n"
            "• Validar el header Origin contra una lista fija — no reflejarlo directamente.\n"
            "• En producción, evitar orígenes con subdominios wildcard (*.ejemplo.com)."
        ),
        "params": [
            {
                "id": "custom_origin",
                "label": "Origen malicioso a inyectar",
                "type": "text",
                "default": "https://evil-attacker.com",
                "placeholder": "https://evil.com",
                "help": "Valor de la cabecera Origin que se enviará al servidor",
            },
        ],
    },
    "ssl_tls": {
        "name": "SSL / TLS",
        "fn": ssl_tls.run,
        "description": (
            "Analiza el certificado SSL, su vigencia, la versión de TLS negociada y el cipher suite. "
            "Versiones antiguas (TLS 1.0/1.1) y cifrados débiles son vulnerables a ataques como "
            "POODLE, BEAST o SWEET32 que permiten descifrar el tráfico."
        ),
        "remediation": (
            "• Habilitar solo TLS 1.2 y TLS 1.3; deshabilitar SSL 3.0, TLS 1.0 y TLS 1.1.\n"
            "• Usar cipher suites con Perfect Forward Secrecy (ECDHE).\n"
            "• Renovar certificados con al menos 30 días de antelación (usar Let's Encrypt + auto-renovación).\n"
            "• Activar HSTS para forzar HTTPS en el navegador.\n"
            "• Validar en: ssllabs.com/ssltest"
        ),
        "params": [],
    },
    "sqli_basic": {
        "name": "SQL Injection (básico)",
        "fn": sqli_basic.run,
        "description": (
            "Inserta caracteres y frases especiales de SQL en parámetros GET para detectar si el servidor "
            "interpreta el input como código SQL. Una inyección exitosa puede revelar datos de la base de datos, "
            "bypassear autenticación o en casos extremos ejecutar comandos en el sistema operativo."
        ),
        "remediation": (
            "• Usar siempre consultas parametrizadas (prepared statements) o un ORM.\n"
            "• Nunca concatenar input del usuario en queries SQL.\n"
            "• Principio de mínimo privilegio en el usuario de base de datos.\n"
            "• Configurar mensajes de error genéricos en producción (no exponer stack traces).\n"
            "• Validar y sanitizar toda entrada en el servidor, nunca solo en el cliente."
        ),
        "params": [
            {
                "id": "timeout",
                "label": "Timeout por petición (segundos)",
                "type": "range",
                "default": 15,
                "min": 3,
                "max": 30,
                "step": 1,
                "help": "Aumentar para detectar time-based SQLi (sleep payloads)",
            },
        ],
    },
    "xss_reflected": {
        "name": "XSS Reflejado",
        "fn": xss_reflected.run,
        "description": (
            "Verifica si los parámetros GET son devueltos en la respuesta HTML sin el encoding adecuado. "
            "Permite a un atacante distribuir una URL manipulada que al ser visitada por la víctima "
            "ejecuta JavaScript en su navegador: robo de cookies, redirección, keylogging."
        ),
        "remediation": (
            "• Encodear toda salida HTML: htmlspecialchars() en PHP, escape() en templates.\n"
            "• Implementar una Content-Security-Policy estricta que bloquee scripts inline.\n"
            "• Usar frameworks que escapan automáticamente (React JSX, Django templates, Angular).\n"
            "• Validar el tipo de dato esperado en el servidor (ej: ID numérico → rechazar strings).\n"
            "• Usar HttpOnly en cookies para que no sean accesibles desde JS aunque haya XSS."
        ),
        "params": [],
    },
    "open_redirect": {
        "name": "Open Redirect",
        "fn": open_redirect.run,
        "description": (
            "Prueba parámetros comunes de redirección con una URL externa controlada por el atacante. "
            "Si el servidor redirige sin validar el destino, se puede crear un link de phishing "
            "que parece legítimo (dominio real) pero lleva al usuario a un sitio malicioso."
        ),
        "remediation": (
            "• No usar input del usuario directamente como destino de redirección.\n"
            "• Si es necesario, validar contra una whitelist de dominios permitidos.\n"
            "• Usar identificadores internos en lugar de URLs: /redirect?to=dashboard en vez de ?url=https://...\n"
            "• Añadir una página intermedia de advertencia al redirigir fuera del dominio."
        ),
        "params": [
            {
                "id": "evil_url",
                "label": "URL externa de redirección",
                "type": "text",
                "default": "https://evil-attacker.com",
                "placeholder": "https://...",
                "help": "URL que el servidor no debería aceptar como destino de redirección",
            },
        ],
    },
    "sensitive_paths": {
        "name": "Rutas Sensibles",
        "fn": sensitive_paths.run,
        "description": (
            "Escanea ~35 rutas conocidas que frecuentemente quedan expuestas en producción: "
            "paneles de administración, archivos .env con credenciales, repositorios Git, "
            "logs, dumps SQL, endpoints de debug de frameworks y documentación de APIs."
        ),
        "remediation": (
            "• Bloquear acceso a rutas sensibles en el servidor web (nginx/Apache/IIS).\n"
            "• Nunca desplegar .env, .git, backups o archivos de configuración en el webroot.\n"
            "• Proteger con autenticación (y 2FA) los paneles de administración.\n"
            "• Deshabilitar endpoints de debug/actuator en producción.\n"
            "• Revisar el .gitignore y usar variables de entorno del sistema, no archivos."
        ),
        "params": [],
    },
    "cookie_flags": {
        "name": "Cookie Flags",
        "fn": cookie_flags.run,
        "description": (
            "Revisa las flags de seguridad en cada cookie de la respuesta. Sin HttpOnly pueden ser "
            "robadas por JavaScript en un ataque XSS. Sin Secure viajan en texto plano por HTTP. "
            "Sin SameSite son vulnerables a CSRF, permitiendo que sitios externos realicen "
            "peticiones autenticadas en nombre de la víctima."
        ),
        "remediation": (
            "• HttpOnly: siempre en cookies de sesión — impide acceso desde document.cookie.\n"
            "• Secure: siempre — garantiza envío solo por HTTPS.\n"
            "• SameSite=Strict o Lax: protección contra CSRF.\n"
            "• Usar el prefijo __Host- para cookies críticas (fuerza Secure + sin Domain).\n"
            "• Establecer un Max-Age razonable y revocar cookies al hacer logout."
        ),
        "params": [],
    },
    "http_methods": {
        "name": "HTTP Methods",
        "fn": http_methods.run,
        "description": (
            "Detecta si el servidor acepta métodos HTTP que no debería: TRACE (permite Cross-Site Tracing, "
            "roba cabeceras de autenticación), PUT/DELETE sin restricciones (puede modificar o eliminar "
            "archivos en el servidor) y CONNECT (tunelización de tráfico)."
        ),
        "remediation": (
            "• Deshabilitar TRACE completamente en nginx/Apache (TraceEnable Off).\n"
            "• Restringir PUT y DELETE solo a endpoints que los necesiten, con autenticación obligatoria.\n"
            "• En nginx: if ($request_method !~ ^(GET|POST|HEAD)$) { return 405; }\n"
            "• Auditar la cabecera Allow del servidor para que no anuncie métodos innecesarios.\n"
            "• Usar un WAF para filtrar métodos no permitidos a nivel de infraestructura."
        ),
        "params": [],
    },
    "path_traversal": {
        "name": "Path Traversal",
        "fn": path_traversal.run,
        "description": (
            "Inserta secuencias '../' en parámetros GET para intentar acceder a archivos del sistema "
            "fuera del directorio web: /etc/passwd, win.ini, variables de entorno del proceso, etc. "
            "Una vulnerabilidad exitosa permite leer configuraciones, credenciales y código fuente del servidor."
        ),
        "remediation": (
            "• Validar y normalizar rutas con os.path.realpath() y verificar que estén dentro del directorio permitido.\n"
            "• Nunca usar input del usuario directamente para construir rutas de archivos.\n"
            "• En Python: usar pathlib.Path.resolve() y verificar que el resultado empiece con el directorio base.\n"
            "• En PHP: usar realpath() + str_starts_with() para validar el directorio.\n"
            "• Implementar una whitelist de archivos/directorios accesibles en vez de blacklist.\n"
            "• Configurar el servidor web para denegar acceso a rutas fuera del webroot."
        ),
        "params": [
            {
                "id": "depth",
                "label": "Profundidad de traversal (niveles ../)",
                "type": "range",
                "default": 4,
                "min": 1,
                "max": 8,
                "step": 1,
                "help": "Cuántos niveles '../' incluir en los payloads",
            },
        ],
    },
    "cmd_injection": {
        "name": "Command Injection",
        "fn": cmd_injection.run,
        "description": (
            "Añade operadores de shell (;, |, &&, $()) a parámetros GET para detectar si el servidor "
            "ejecuta los valores como comandos del sistema operativo. Es una de las vulnerabilidades más "
            "críticas: permite ejecución remota de código (RCE), lectura de archivos y movimiento lateral."
        ),
        "remediation": (
            "• Nunca pasar input del usuario a funciones como exec(), system(), popen(), subprocess.shell=True.\n"
            "• Si se necesita ejecutar comandos, usar listas de argumentos: subprocess.run(['ping', host], shell=False).\n"
            "• Validar input con whitelist de caracteres permitidos (solo alfanuméricos + puntos para hostnames).\n"
            "• Usar shlex.quote() en Python para escapar argumentos si shell=True es inevitable.\n"
            "• Correr el proceso web con el mínimo de privilegios posible (usuario sin sudo).\n"
            "• Considerar sandboxing (Docker, chroot, seccomp) para limitar el daño en caso de explotación."
        ),
        "params": [
            {
                "id": "timeout",
                "label": "Timeout por petición (segundos)",
                "type": "range",
                "default": 10,
                "min": 3,
                "max": 20,
                "step": 1,
                "help": "Aumentar para detectar time-based injection con sleep",
            },
        ],
    },
    "csrf": {
        "name": "CSRF",
        "fn": csrf.run,
        "description": (
            "Verifica si los formularios POST tienen tokens CSRF y si el servidor acepta peticiones "
            "sin cabeceras de origen. CSRF permite a un sitio malicioso realizar acciones en nombre "
            "del usuario autenticado: cambiar email/contraseña, transferir fondos, borrar datos."
        ),
        "remediation": (
            "• Incluir un token CSRF único por sesión en todos los formularios POST: Django CSRF middleware, "
            "Laravel @csrf, Express csurf.\n"
            "• Verificar la cabecera Origin/Referer en el servidor para peticiones sensibles.\n"
            "• Usar SameSite=Strict o SameSite=Lax en cookies de sesión.\n"
            "• Para APIs JSON: requerir cabecera personalizada (X-Requested-With: XMLHttpRequest).\n"
            "• Implementar re-autenticación para acciones críticas (cambio de contraseña, pagos)."
        ),
        "params": [],
    },
    "info_disclosure": {
        "name": "Information Disclosure",
        "fn": info_disclosure.run,
        "description": (
            "Provoca respuestas de error con peticiones malformadas para detectar si el servidor filtra "
            "información sensible: stack traces con rutas de archivos, versiones de frameworks, IPs internas, "
            "credenciales en variables de entorno, connection strings de bases de datos."
        ),
        "remediation": (
            "• Configurar manejo de errores genérico en producción (nunca mostrar stack traces al usuario).\n"
            "• Django: DEBUG=False en producción. Flask: app.debug=False. Express: no usar err.stack en respuesta.\n"
            "• Eliminar o reconfigurar cabeceras Server, X-Powered-By, X-Runtime.\n"
            "• Deshabilitar páginas de debug/profiler en producción (/debug, /_profiler, /phpinfo.php).\n"
            "• Usar variables de entorno del sistema para credenciales, no archivos de config en el webroot.\n"
            "• Configurar un handler 404/500 personalizado que no revele información interna."
        ),
        "params": [],
    },
}


@app.get("/", response_class=HTMLResponse)
async def index():
    return FileResponse(STATIC_DIR / "index.html")


@app.get("/tests")
async def list_tests():
    return [
        {
            "id": k,
            "name": v["name"],
            "description": v["description"],
            "remediation": v["remediation"],
            "params": v.get("params", []),
        }
        for k, v in TESTS.items()
    ]


@app.websocket("/ws/scan")
async def scan(ws: WebSocket):
    await ws.accept()
    try:
        data = await ws.receive_json()
        url: str = data.get("url", "").strip()
        selected: list[str] = data.get("tests", list(TESTS.keys()))
        all_params: dict = data.get("params", {})

        if not url.startswith(("http://", "https://")):
            await ws.send_json({"type": "error", "msg": "URL inválida. Debe empezar con http:// o https://"})
            await ws.close()
            return

        for test_id in selected:
            if test_id not in TESTS:
                continue

            t = TESTS[test_id]
            await ws.send_json({"type": "header", "msg": t["name"], "id": test_id})

            test_params = all_params.get(test_id, {})
            try:
                async for level, msg in t["fn"](url, **test_params):
                    await ws.send_json({"type": level, "msg": msg, "test": test_id})
                    await asyncio.sleep(0)
            except Exception as e:
                await ws.send_json({"type": "error", "msg": f"Error interno: {e}", "test": test_id})

            await ws.send_json({"type": "done", "test": test_id})

        await ws.send_json({"type": "finished"})

    except WebSocketDisconnect:
        pass
    except Exception as e:
        try:
            await ws.send_json({"type": "error", "msg": str(e)})
        except Exception:
            pass

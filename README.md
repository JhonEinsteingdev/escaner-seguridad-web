# 🛡️ Security Scanner

Dashboard de pruebas de seguridad web en tiempo real. Escanea una URL objetivo contra múltiples vectores de vulnerabilidad y muestra los resultados en vivo mediante WebSocket.

> ⚠️ **Uso responsable:** Solo para sitios propios o con autorización explícita del propietario.

---

## ✨ Características

- **14 tests de seguridad** listos para usar
- **Resultados en tiempo real** via WebSocket
- **Parámetros configurables** por test (concurrencia, timeouts, payloads personalizados)
- **Puntuación de seguridad** (A–F) al finalizar el escaneo
- **Historial** de los últimos 5 escaneos (persistido en `localStorage`)
- **Exportación** de reportes en HTML autocontenido
- Interfaz oscura con DaisyUI + Tailwind CSS

---

## 🧪 Tests disponibles

| ID | Nombre | Descripción |
|----|--------|-------------|
| `rate_limit` | Rate Limiting | Detecta si el servidor limita peticiones (protección contra brute-force/DoS) |
| `security_headers` | Security Headers | Verifica cabeceras HTTP de seguridad (HSTS, CSP, X-Frame-Options…) |
| `cors` | CORS Misconfiguration | Detecta reflejo de orígenes arbitrarios en `Access-Control-Allow-Origin` |
| `ssl_tls` | SSL / TLS | Analiza certificado, versión TLS y cipher suites |
| `sqli_basic` | SQL Injection | Inyección de payloads SQL en parámetros GET |
| `xss_reflected` | XSS Reflejado | Detecta parámetros reflejados sin encoding en la respuesta HTML |
| `open_redirect` | Open Redirect | Prueba parámetros de redirección con URLs externas maliciosas |
| `sensitive_paths` | Rutas Sensibles | Escanea ~35 rutas conocidas (.env, .git, /admin, /debug…) |
| `cookie_flags` | Cookie Flags | Revisa flags `HttpOnly`, `Secure` y `SameSite` en cookies |
| `http_methods` | HTTP Methods | Detecta métodos peligrosos habilitados (TRACE, PUT, DELETE…) |
| `path_traversal` | Path Traversal | Intenta acceder a archivos del sistema con secuencias `../` |
| `cmd_injection` | Command Injection | Inyecta operadores de shell en parámetros GET (RCE) |
| `csrf` | CSRF | Verifica tokens CSRF en formularios POST |
| `info_disclosure` | Information Disclosure | Provoca errores para detectar stack traces y datos internos expuestos |

---

## 🚀 Instalación

### Requisitos

- Python 3.10+

### Pasos

```bash
# 1. Clonar el repositorio
git clone https://github.com/tu-usuario/security-scanner.git
cd security-scanner

# 2. (Opcional) Crear entorno virtual
python -m venv .venv
source .venv/bin/activate   # Linux / macOS
.venv\Scripts\activate      # Windows

# 3. Instalar dependencias
pip install -r requirements.txt

# 4. Iniciar el servidor
python -m uvicorn main:app --host 127.0.0.1 --port 8080 --reload
```

Abre el navegador en **http://localhost:8080**

---

## 📁 Estructura del proyecto

```
security-scanner/
├── main.py              # Servidor FastAPI + WebSocket endpoint
├── requirements.txt     # Dependencias Python
├── static/
│   └── index.html       # SPA del dashboard (DaisyUI + Tailwind)
└── tests/
    ├── __init__.py
    ├── rate_limit.py
    ├── security_headers.py
    ├── cors.py
    ├── ssl_tls.py
    ├── sqli_basic.py
    ├── xss_reflected.py
    ├── open_redirect.py
    ├── sensitive_paths.py
    ├── cookie_flags.py
    ├── http_methods.py
    ├── path_traversal.py
    ├── cmd_injection.py
    ├── csrf.py
    └── info_disclosure.py
```

---

## 🔌 Flujo de la aplicación

```
Browser  ──WebSocket──▶  /ws/scan
                              │
                     itera tests seleccionados
                              │
                    tests/módulo.py  →  yield (level, msg)
                              │
                    { type, msg, test }  ──▶  Browser
```

**Niveles de mensaje:** `pass` · `fail` · `warn` · `info` · `error` · `header` · `done` · `finished`

---

## ➕ Agregar un nuevo test

1. Crear `tests/mi_test.py` con un generador async:

```python
async def run(url: str):
    yield "info", "Iniciando mi test..."
    # ... lógica del test
    yield "pass", "Todo correcto."
```

2. Importarlo en `main.py` y registrarlo en el dict `TESTS`:

```python
from tests import mi_test

TESTS = {
    # ...
    "mi_test": {
        "name": "Mi Test",
        "fn": mi_test.run,
        "description": "Qué detecta y por qué importa.",
        "remediation": "Cómo solucionarlo paso a paso.",
        "params": [],   # parámetros configurables opcionales
    },
}
```

---

## 📦 Dependencias

| Paquete | Versión | Uso |
|---------|---------|-----|
| `fastapi` | 0.115.0 | Framework web |
| `uvicorn` | 0.30.6 | Servidor ASGI |
| `httpx` | 0.27.2 | Cliente HTTP async |
| `websockets` | 13.1 | Soporte WebSocket |
| `python-multipart` | 0.0.12 | Parsing de formularios |

---

## 📄 Licencia

MIT © 2025

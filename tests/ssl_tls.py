import ssl
import socket
import datetime
from urllib.parse import urlparse


async def run(url: str):
    yield "info", f"Analizando SSL/TLS para {url}..."

    parsed = urlparse(url)
    hostname = parsed.hostname
    port = parsed.port or (443 if parsed.scheme == "https" else 80)

    if parsed.scheme != "https":
        yield "warn", "La URL usa HTTP — no hay SSL/TLS que analizar."
        yield "fail", "El sitio no usa HTTPS: los datos viajan en texto plano."
        return

    # Certificate info
    try:
        ctx = ssl.create_default_context()
        with socket.create_connection((hostname, port), timeout=10) as sock:
            with ctx.wrap_socket(sock, server_hostname=hostname) as ssock:
                cert = ssock.getpeercert()
                cipher = ssock.cipher()
                version = ssock.version()

        yield "pass", f"Certificado válido para: {hostname}"

        # Expiry
        not_after = cert.get("notAfter", "")
        if not_after:
            expiry = datetime.datetime.strptime(not_after, "%b %d %H:%M:%S %Y %Z")
            days_left = (expiry - datetime.datetime.utcnow()).days
            if days_left < 0:
                yield "fail", f"Certificado EXPIRADO hace {abs(days_left)} días."
            elif days_left < 30:
                yield "warn", f"Certificado expira en {days_left} días — renovar pronto."
            else:
                yield "pass", f"Certificado expira en {days_left} días ({expiry.date()})."

        # SANs
        sans = [v for t, v in cert.get("subjectAltName", []) if t == "DNS"]
        yield "info", f"SANs: {', '.join(sans[:5]) if sans else 'ninguno'}"

        # TLS version
        if version in ("TLSv1", "TLSv1.1"):
            yield "fail", f"Versión TLS obsoleta: {version} — vulnerable a ataques."
        else:
            yield "pass", f"Versión TLS: {version}"

        # Cipher suite
        if cipher:
            cipher_name, tls_ver, bits = cipher
            yield "info", f"Cipher suite: {cipher_name} ({bits} bits)"
            if bits and bits < 128:
                yield "fail", f"Cifrado débil: {bits} bits."
            elif "RC4" in cipher_name or "DES" in cipher_name or "NULL" in cipher_name:
                yield "fail", f"Algoritmo inseguro en cipher suite: {cipher_name}"
            else:
                yield "pass", "Cipher suite considerada segura."

    except ssl.SSLCertVerificationError as e:
        yield "fail", f"Error de verificación de certificado: {e}"
    except ssl.CertificateError as e:
        yield "fail", f"Certificado no coincide con hostname: {e}"
    except Exception as e:
        yield "error", f"Error al conectar SSL: {e}"

    # Check HTTP → HTTPS redirect
    import httpx
    try:
        http_url = url.replace("https://", "http://", 1)
        async with httpx.AsyncClient(timeout=10, follow_redirects=False) as client:
            r = await client.get(http_url)
        if r.status_code in (301, 302, 307, 308):
            loc = r.headers.get("location", "")
            if loc.startswith("https://"):
                yield "pass", f"Redirección HTTP→HTTPS correcta ({r.status_code})."
            else:
                yield "warn", f"Redirección HTTP no apunta a HTTPS: {loc}"
        else:
            yield "fail", "Sin redirección HTTP→HTTPS — el sitio responde en HTTP sin redirigir."
    except Exception:
        pass

import asyncio
import httpx
from collections import Counter


async def run(url: str, requests_count: int = 30, concurrency: int = 10):
    yield "info", f"Enviando {requests_count} peticiones a {url} con concurrencia {concurrency}..."

    status_codes = []
    times = []
    retry_afters = []

    async with httpx.AsyncClient(timeout=10, follow_redirects=True) as client:
        semaphore = asyncio.Semaphore(concurrency)

        async def fetch():
            async with semaphore:
                try:
                    r = await client.get(url)
                    retry_afters.append(r.headers.get("retry-after", ""))
                    times.append(r.elapsed.total_seconds())
                    return r.status_code
                except Exception:
                    return 0

        tasks = [fetch() for _ in range(requests_count)]
        results = await asyncio.gather(*tasks)
        status_codes = list(results)

    counts = Counter(status_codes)
    yield "info", f"Resumen de respuestas: {dict(counts)}"

    if 429 in counts:
        yield "pass", f"Rate limiting ACTIVO: {counts[429]} respuestas 429 detectadas."
        retry = [r for r in retry_afters if r]
        if retry:
            yield "info", f"Retry-After header encontrado: {retry[0]}"
    elif 503 in counts and counts[503] > requests_count * 0.3:
        yield "warn", "Posible throttling via 503 Service Unavailable."
    elif all(c == 200 for c in status_codes if c != 0):
        yield "fail", "Rate limiting NO detectado: todas las peticiones respondieron 200."
        yield "info", "El endpoint es potencialmente vulnerable a ataques de fuerza bruta o scraping."
    else:
        yield "warn", f"Resultado mixto: {dict(counts)} — revisar manualmente."

    if times:
        avg = sum(times) / len(times)
        yield "info", f"Tiempo de respuesta promedio: {avg:.3f}s"

# FinGuard API image: small base, non-root user, no build tools at runtime.
FROM python:3.13-slim

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PIP_NO_CACHE_DIR=1 \
    PIP_DISABLE_PIP_VERSION_CHECK=1

WORKDIR /srv

RUN groupadd --system --gid 10001 finguard \
 && useradd --system --uid 10001 --gid finguard --no-create-home --shell /usr/sbin/nologin finguard \
 && mkdir -p /var/log/finguard \
 && chown finguard:finguard /var/log/finguard

COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt

COPY finguard ./finguard

USER finguard
EXPOSE 8000

# --proxy-headers + --forwarded-allow-ips: trust X-Forwarded-For ONLY from Nginx,
# so request.client.host is the real attacker IP (log contract field "srcip").
CMD ["sh", "-c", "exec uvicorn finguard.main:app --host 0.0.0.0 --port 8000 --proxy-headers --forwarded-allow-ips \"${TRUSTED_PROXY_IP}\" --no-server-header"]

# FinGuard API image: small base, non-root user, no build tools at runtime.
FROM python:3.13-slim

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PIP_NO_CACHE_DIR=1 \
    PIP_DISABLE_PIP_VERSION_CHECK=1

WORKDIR /srv

# Apply Debian security fixes released after the base image was built (Trivy
# found HIGH OpenSSL/zstd CVEs that the latest python:3.13-slim still carried).
RUN apt-get update \
 && apt-get upgrade -y --no-install-recommends \
 && rm -rf /var/lib/apt/lists/*

RUN groupadd --system --gid 10001 finguard \
 && useradd --system --uid 10001 --gid finguard --no-create-home --shell /usr/sbin/nologin finguard \
 && mkdir -p /var/log/finguard \
 && chown finguard:finguard /var/log/finguard

# --require-hashes: every package must match the sha256 in the lock file
# (scripts/lock_deps.sh), so a tampered or swapped package fails the build.
# pip is removed afterwards: the app never installs anything at runtime, pip's
# vendored libraries (urllib3, msgpack, setuptools) were the image's only HIGH
# findings, and an intruder loses an easy way to pull in tools.
COPY requirements.txt .
RUN pip install --no-cache-dir --require-hashes -r requirements.txt \
 && python -m pip uninstall --yes pip

COPY finguard ./finguard

# Numeric uid:gid, so the runtime (and Kubernetes runAsNonRoot) can verify non-root.
USER 10001:10001
EXPOSE 8000

HEALTHCHECK --interval=15s --timeout=3s --start-period=20s --retries=3 \
  CMD ["python", "-c", "import urllib.request; urllib.request.urlopen('http://127.0.0.1:8000/health', timeout=2)"]

# --proxy-headers + --forwarded-allow-ips: trust X-Forwarded-For ONLY from Nginx,
# so request.client.host is the real attacker IP (log contract field "srcip").
CMD ["sh", "-c", "exec uvicorn finguard.main:app --host 0.0.0.0 --port 8000 --proxy-headers --forwarded-allow-ips \"${TRUSTED_PROXY_IP}\" --no-server-header"]

# Small attacker container: Python + requests + curl. Scripts are mounted at /sims.
FROM python:3.13-slim

ENV PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1

RUN apt-get update \
 && apt-get install -y --no-install-recommends curl \
 && rm -rf /var/lib/apt/lists/* \
 && pip install --no-cache-dir requests==2.32.5 \
 && useradd --create-home --uid 10002 attacker

USER attacker
WORKDIR /sims

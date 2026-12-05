#!/bin/bash
# Regenerate app/requirements.txt and app/requirements-dev.txt (pins + sha256
# hashes) from the .in files, inside the same Python image as the app.
set -euo pipefail
cd "$(dirname "$0")/../app"
docker run --rm -u "$(id -u):$(id -g)" -e HOME=/tmp -v "$PWD":/work -w /work python:3.13-slim sh -c '
  pip install --quiet --user pip-tools==7.7.0 &&
  export PATH="$HOME/.local/bin:$PATH" &&
  pip-compile --quiet --generate-hashes --allow-unsafe --strip-extras --no-emit-index-url \
      --output-file requirements.txt requirements.in &&
  pip-compile --quiet --generate-hashes --allow-unsafe --strip-extras --no-emit-index-url \
      --output-file requirements-dev.txt requirements-dev.in
'
echo "Locked: $(grep -c '==' requirements.txt) runtime / $(grep -c '==' requirements-dev.txt) dev packages"

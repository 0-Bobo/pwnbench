# Pwnbench: minimal runnable image (Phase 38 groundwork).
#
# Installs the MIT core (pyproject [project.dependencies]). The optional analysis
# extras (angr/unicorn/keystone/py7zr/…) are runtime-optional behind HAS_* feature
# flags (the app degrades to clean hints without them) and are intentionally NOT
# baked in, to keep the distributable artifact small.
FROM python:3.12-slim

WORKDIR /app

COPY pyproject.toml README.md ./
COPY triage_web/ ./triage_web/
COPY main.py ./

RUN pip install --no-cache-dir .

# server.main() refuses a non-loopback --host without the risk ack (the server has
# no auth: /api/solver/execute runs arbitrary code). The ack here is the image's
# contract: only bind it to a network you actually trust.
EXPOSE 8888
CMD ["python", "main.py", "--host", "0.0.0.0", "--i-understand-the-network-risk"]

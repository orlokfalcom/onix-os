# Onix OS - Container Multi-Stage Debian Endurecido (C11 Sandbox + Python Zero-Trust)
# Estagio 1: Compila a biblioteca de hardening de kernel em C11 (libonix_sandbox.so)
FROM debian:bookworm-slim AS c-builder

RUN apt-get update \
    && apt-get install -y --no-install-recommends gcc libc6-dev make \
    && rm -rf /var/lib/apt/lists/*

WORKDIR /build
COPY native/onix-sandbox-c /build/onix-sandbox-c
RUN make -C /build/onix-sandbox-c

# Estagio 2: Runtime minimo sem compiladores, usuario nao-root, zero portas expostas
FROM debian:bookworm-slim

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    LANG=C.UTF-8

RUN apt-get update \
    && apt-get install -y --no-install-recommends python3 ca-certificates \
    && rm -rf /var/lib/apt/lists/* \
    && useradd -m -u 10001 -s /bin/bash onix

WORKDIR /opt/onix-os
COPY --chown=onix:onix . /opt/onix-os
COPY --from=c-builder --chown=onix:onix /build/onix-sandbox-c/libonix_sandbox.so /opt/onix-os/native/onix-sandbox-c/libonix_sandbox.so

USER onix

# Nenhum servico de rede e exposto por padrao.
ENTRYPOINT ["python3", "main.py"]

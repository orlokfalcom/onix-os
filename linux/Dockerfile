# Onix OS - Container base Debian endurecido (sem servicos de rede expostos)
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

USER onix

# Nenhum servico de rede e exposto por padrao.
ENTRYPOINT ["python3", "main.py"]

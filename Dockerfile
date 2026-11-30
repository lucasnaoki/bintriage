FROM python:3.11-slim

WORKDIR /app

COPY pyproject.toml README.md ./
COPY bintriage ./bintriage
COPY rules ./rules
COPY scripts ./scripts

RUN pip install --no-cache-dir -e ".[rich]"

ENTRYPOINT ["bintriage"]
CMD ["--help"]

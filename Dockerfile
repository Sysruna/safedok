FROM python:3.12-slim

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    SAFEDOK_DATA_DIR=/data \
    SAFEDOK_HOST=0.0.0.0 \
    SAFEDOK_PORT=8787

RUN useradd --create-home --uid 1000 safedok && mkdir -p /data && chown 1000:1000 /data && chmod 0700 /data
WORKDIR /app

COPY requirements.txt pyproject.toml ./
RUN pip install --no-cache-dir -r requirements.txt

COPY safedok ./safedok
RUN pip install --no-cache-dir --no-deps .

USER safedok
VOLUME ["/data"]
EXPOSE 8787

CMD ["safedok", "serve", "--host", "0.0.0.0", "--port", "8787"]

FROM python:3.12-slim

RUN apt-get update \
 && apt-get install -y --no-install-recommends git tzdata rsync openssh-client sshpass \
 && rm -rf /var/lib/apt/lists/*

WORKDIR /opt/webspace-guard
COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt

COPY app ./app

ARG APP_VERSION=dev

ENV APP_VERSION=${APP_VERSION} \
    DATA_DIR=/data \
    TZ=Europe/Berlin \
    PYTHONUNBUFFERED=1

VOLUME ["/data"]
EXPOSE 8080

CMD ["uvicorn", "app.main:app", "--host", "0.0.0.0", "--port", "8080"]

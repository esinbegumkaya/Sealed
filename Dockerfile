FROM python:3.12-slim

ENV PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1
WORKDIR /app
COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt
COPY sealed ./sealed
COPY web/index.html web/app.html ./web/
COPY web/css ./web/css
COPY web/js ./web/js
COPY web/fonts ./web/fonts
COPY web/assets ./web/assets

RUN useradd --create-home --uid 10001 relay && mkdir /data && chown relay /data
USER relay
VOLUME /data
EXPOSE 6001
HEALTHCHECK --interval=30s --timeout=3s CMD python -c "import urllib.request; urllib.request.urlopen('http://127.0.0.1:6001/healthz')"
CMD ["python", "-m", "sealed", "relay", "--host", "0.0.0.0", "--port", "6001", "--state", "/data/relay.json"]

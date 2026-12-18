FROM python:3.12-slim

# toolchain để build .exe/.dll/.so + go + lua
RUN apt-get update && apt-get install -y --no-install-recommends \
        build-essential mingw-w64 golang-go lua5.4 \
        zip unzip git ca-certificates \
    && rm -rf /var/lib/apt/lists/*

WORKDIR /app
COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt

COPY . .
RUN mkdir -p /app/workspace

ENV WORKSPACE=/app/workspace PORT=8080 PYTHONUNBUFFERED=1
CMD ["python", "start.py"]

FROM python:3.9-slim

ENV PYTHONUNBUFFERED=1

# Install PostgreSQL client
RUN apt-get update && apt-get install -y \
    postgresql-client \
    && rm -rf /var/lib/apt/lists/*

WORKDIR /app

COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt

# Create necessary directories
RUN mkdir -p static/uploads templates

COPY . .

# Ensure uploads directory exists and has proper permissions
RUN chmod 777 static/uploads
RUN chmod +x /app/start.sh

EXPOSE 5000

HEALTHCHECK --interval=30s --timeout=10s --start-period=30s --retries=3 \
  CMD python -c "import sys, urllib.request; base='http://127.0.0.1:5000'; sys.exit(0 if all(urllib.request.urlopen(base + path, timeout=3).getcode() == 200 for path in ('/healthz', '/')) else 1)"

CMD ["./start.sh"]

FROM python:3.13-slim
RUN command -v openssl >/dev/null || (apt-get update && apt-get install -y --no-install-recommends openssl && rm -rf /var/lib/apt/lists/*)
WORKDIR /app
COPY skip_server.py admin.py lab.py ui.html logo.png ffdhe2048.pem ./
RUN useradd --uid 10001 --no-create-home skip
USER 10001
EXPOSE 8080 8443 8444
ENV PYTHONUNBUFFERED=1
CMD ["python", "/app/skip_server.py"]

# SecureEnterpriseRAG API over the demo corpus.
#   docker build -t securerag .
#   docker run --rm -p 8000:8000 -e SECURERAG_MASTER_KEY=$(openssl rand -base64 32) securerag
FROM python:3.12-slim
WORKDIR /app
COPY pyproject.toml README.md LICENSE ./
COPY src ./src
COPY policies ./policies
RUN pip install --no-cache-dir ".[server]" && rm -rf /root/.cache \
 && useradd --create-home --uid 1000 app
USER app
EXPOSE 8000
ENTRYPOINT ["securerag"]
CMD ["serve", "--host", "0.0.0.0", "--port", "8000"]

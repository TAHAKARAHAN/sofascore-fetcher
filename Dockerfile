# SofaScore fetcher — herhangi bir container host'unda koşar (Hugging Face Spaces, Cloud Run,
# Koyeb, Oracle, VPS...). HF Spaces varsayılan portu 7860; Cloud Run PORT=8080 gönderir → ${PORT}
# ikisini de karşılar. HF best-practice: non-root user.
FROM python:3.12-slim

# HF Spaces güvenlik önerisi: root olmayan kullanıcı (uid 1000).
RUN useradd -m -u 1000 user

WORKDIR /app
COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt
COPY app.py .

USER user
# HF Spaces → 7860 (app_port ile eşleşir). Cloud Run/diğerleri PORT env'i ile override eder.
ENV PORT=7860
EXPOSE 7860
CMD ["sh", "-c", "uvicorn app:app --host 0.0.0.0 --port ${PORT}"]

# SofaScore fetcher — herhangi bir container host'unda koşar (Hugging Face Spaces, Cloud Run,
# Koyeb, Oracle, VPS...). HF Spaces varsayılan portu 7860; Cloud Run PORT=8080 gönderir → ${PORT}
# ikisini de karşılar. HF best-practice: non-root user.
# Playwright'in resmi imajı Chromium'u ve TUM sistem kutuphanelerini hazir getirir.
# python:3.12-slim uzerine `playwright install-deps` kurmak ~40 apt paketi demek ve surumle
# birlikte kayiyor; resmi imaj bu bagimliligi versiyonla birlikte sabitliyor.
FROM mcr.microsoft.com/playwright/python:v1.49.0-noble

# Root olmayan kullanici (imajda hazir gelen `pwuser`).
WORKDIR /app
COPY requirements.txt .
RUN pip install --no-cache-dir --break-system-packages -r requirements.txt
COPY app.py .
RUN chown -R pwuser:pwuser /app

USER pwuser
# HF Spaces → 7860 (app_port ile eşleşir). Cloud Run/diğerleri PORT env'i ile override eder.
ENV PORT=7860
EXPOSE 7860
CMD ["sh", "-c", "uvicorn app:app --host 0.0.0.0 --port ${PORT}"]

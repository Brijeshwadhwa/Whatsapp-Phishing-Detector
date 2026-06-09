# WhatsApp Phishing Detector - Docker image
# Build:  docker build -t whatsapp-phishing-detector .
# Run UI: docker run -p 8501:8501 whatsapp-phishing-detector
# Run Bot: docker run -p 5000:5000 -e APP_MODE=bot whatsapp-phishing-detector

FROM python:3.11-slim

WORKDIR /app

# System deps for torch/transformers
RUN apt-get update && apt-get install -y --no-install-recommends \
    build-essential \
    && rm -rf /var/lib/apt/lists/*

COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt

COPY . .

# Pre-download the AI model during build (optional – removes first-run delay)
# Uncomment the next line if you want the model baked into the image (~1.6 GB larger):
# RUN python -c "from transformers import pipeline; pipeline('zero-shot-classification', model='facebook/bart-large-mnli')"

ENV APP_MODE=ui
ENV PORT=8501

EXPOSE 5000 8501

# Start Streamlit UI by default; set APP_MODE=bot for Flask webhook
CMD if [ "$APP_MODE" = "bot" ]; then \
      gunicorn --bind 0.0.0.0:5000 --workers 2 --threads 4 whatsapp_bot:app; \
    else \
      streamlit run app.py --server.port=8501 --server.address=0.0.0.0 --browser.gatherUsageStats=false; \
    fi

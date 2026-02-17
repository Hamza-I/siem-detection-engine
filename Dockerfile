FROM python:3.11-slim

LABEL maintainer="github.com/yourusername"
LABEL description="SIEM Log Detection Engine — Python-based threat detection using Sigma-like YAML rules"

WORKDIR /app

# Install dependencies first (layer cache-friendly)
COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt

# Copy project source
COPY . .

# Create output directory for saved reports
RUN mkdir -p output

ENTRYPOINT ["python", "main.py"]

# Default: run the demo with sample logs
CMD ["--demo", "--verbose"]

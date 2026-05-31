FROM python:3.12-slim

WORKDIR /app

# Install dependencies
COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt gunicorn

# Copy application
COPY . .

# Set production environment
ENV FLASK_ENV=production
ENV PORT=8080

EXPOSE 8080

# Run with gunicorn (production WSGI server)
CMD exec gunicorn --bind :$PORT --workers 1 --threads 2 --timeout 120 app:app

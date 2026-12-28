FROM python:3.14-slim
WORKDIR /app
COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt && useradd -m tower && install -d -o tower -g tower /var/lib/cloudwatchtower
COPY *.py alembic.ini ./
COPY versions versions
USER tower
CMD ["sh","-c","python -m alembic upgrade head && python store.py && python -m uvicorn main:app --host 0.0.0.0 --no-access-log"]

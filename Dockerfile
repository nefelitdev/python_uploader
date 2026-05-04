FROM python:3.11-slim

WORKDIR /app

COPY server.py .

RUN pip install --no-cache-dir fastapi uvicorn cryptography sqlalchemy psycopg2-binary

RUN mkdir uploads

ENV APP_MAX_FILE_SIZE_MB=1024
ENV APP_EXP_SEC=1209600

EXPOSE 8000

CMD ["python", "server.py"]

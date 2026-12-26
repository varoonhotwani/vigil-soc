FROM python:3.13-slim
WORKDIR /app
COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt
COPY vigil ./vigil
RUN useradd --create-home vigil && mkdir /data && chown vigil /data
USER vigil
ENV VIGIL_HOST=0.0.0.0 VIGIL_DB=/data/vigil.db PYTHONUNBUFFERED=1
EXPOSE 8000
CMD ["python", "-m", "vigil", "demo"]

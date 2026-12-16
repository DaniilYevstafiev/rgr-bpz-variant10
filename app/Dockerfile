FROM python:3.12-slim

WORKDIR /app

RUN mkdir -p /home/kali/Desktop/upload

COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt

COPY . .

EXPOSE 8081

CMD ["python", "vulnerable-flask-app-linux.py"]

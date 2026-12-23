FROM python:latest

ENV DB_PASSWORD=lab-senha-falsa-0001
ADD https://example.com/instalador.sh /tmp/instalador.sh
RUN apt-get update && apt-get install -y curl openssh-server
COPY . /app
WORKDIR /app
EXPOSE 22 8000
CMD ["python", "app.py"]

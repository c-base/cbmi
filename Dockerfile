FROM python:3.13

VOLUME /opt/cbmi
VOLUME /app/data

RUN apt-get update && apt-get install -y libsasl2-dev python3-dev libldap2-dev libssl-dev

ADD requirements.txt /requirements.txt
RUN pip install --upgrade pip
RUN pip install --upgrade -r /requirements.txt

RUN useradd -ms /bin/bash cbmi

# USER cbmi

EXPOSE 8000
ENTRYPOINT ["/opt/cbmi/start"]

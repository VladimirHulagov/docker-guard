FROM docker:cli

RUN apk add --no-cache --repository https://dl-cdn.alpinelinux.org/alpine/edge/community python3 docker-cli-compose

COPY guard.py /guard.py

EXPOSE 2375
CMD ["python3", "/guard.py"]

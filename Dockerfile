FROM python:3.12-alpine

COPY guard.py /guard.py

EXPOSE 2375
CMD ["python", "/guard.py"]

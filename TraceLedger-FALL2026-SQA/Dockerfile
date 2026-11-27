FROM python:3.12-slim
WORKDIR /app
COPY requirements-sqa.txt .
RUN python -m pip install --no-cache-dir -r requirements-sqa.txt
COPY *.py .
COPY TEST_ARTIFACTS ./TEST_ARTIFACTS
CMD ["python", "sqa_check.py", "--output", "sqa-output"]

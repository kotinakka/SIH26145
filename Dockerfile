# Use lightweight official Python image
FROM python:3.10-slim

# Set working directory inside container
WORKDIR /app

# Copy and install python dependencies first (optimizes Docker caching)
COPY backend/requirements.txt ./backend/
RUN pip install --no-cache-dir -r backend/requirements.txt

# Copy the rest of the project files into the container
COPY . .

# main.py uses flat imports (e.g. `from database import ...`),
# so run from inside backend/
WORKDIR /app/backend

# Expose the FastAPI port
EXPOSE 8000

# Start FastAPI using uvicorn binding to all network interfaces
CMD ["uvicorn", "main:app", "--host", "0.0.0.0", "--port", "8000"]


from fastapi import FastAPI

app = FastAPI(
    title="RelayOps API",
    description="Webhook Delivery and Reliability Platform",
    version="1.0.0"
)


@app.get("/")
def root():
    return {
        "message": "Welcome to RelayOps",
        "status": "running",
        "version": "1.0.0"
    }


@app.get("/health")
def health_check():
    return {
        "status": "healthy",
        "service": "RelayOps API"
    }

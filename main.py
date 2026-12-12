from fastapi import FastAPI, HTTPException
from fastapi.middleware.cors import CORSMiddleware
from pydantic import BaseModel
from analyzer import analyze_scam

app = FastAPI(title="KavachLens API")

app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],
    allow_methods=["*"],
    allow_headers=["*"],
)

class ScanRequest(BaseModel):
    content: str
    input_type: str = "text"

@app.get("/")
def health_check():
    return {"status": "KavachLens API is running"}

@app.post("/api/scan")
def scan_endpoint(req: ScanRequest):
    if not req.content.strip():
        raise HTTPException(status_code=400, detail="Content cannot be empty")
    try:
        return analyze_scam(req.content, req.input_type)
    except Exception as e:
        raise HTTPException(status_code=500, detail=str(e))

import os
import pandas as pd
from typing import List, Optional
from fastapi import FastAPI, HTTPException, Query
from fastapi.middleware.cors import CORSMiddleware
from fastapi.staticfiles import StaticFiles
from pydantic import BaseModel, Field

from ml_model import detector, DATASET_FILE

app = FastAPI(
    title="AI Phishing Detection Engine API",
    description="Machine Learning REST API & Web Application for real-time URL Phishing Detection",
    version="1.0.0"
)

app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)

class ScanRequest(BaseModel):
    url: str = Field(..., json_schema_extra={"example": "http://paypal-security-check.xyz/verify.php"})

class BatchScanRequest(BaseModel):
    urls: List[str] = Field(..., json_schema_extra={"example": ["https://google.com", "http://192.168.1.1/login"]})

class RetrainRequest(BaseModel):
    n_estimators: Optional[int] = Field(100, ge=10, le=500)
    max_depth: Optional[int] = Field(15, ge=2, le=50)
    test_size: Optional[float] = Field(0.2, ge=0.1, le=0.5)

@app.on_event("startup")
def startup_event():
    detector.load_or_train()

@app.get("/api/v1/health")
def health_check():
    return {
        "status": "online",
        "service": "AI Phishing Detection API",
        "version": "1.0.0",
        "model_loaded": detector.is_trained,
        "docs_url": "/docs"
    }

@app.post("/api/v1/scan")
def scan_url(payload: ScanRequest):
    if not payload.url or len(payload.url.strip()) < 3:
        raise HTTPException(status_code=400, detail="Invalid or empty URL provided.")
    
    try:
        result = detector.predict_url(payload.url)
        return {"success": True, "data": result}
    except Exception as e:
        raise HTTPException(status_code=500, detail=f"Prediction error: {str(e)}")

@app.post("/api/v1/scan-batch")
def scan_batch(payload: BatchScanRequest):
    if not payload.urls:
        raise HTTPException(status_code=400, detail="URL list cannot be empty.")
    
    results = []
    for u in payload.urls[:50]:
        if u and len(u.strip()) >= 3:
            res = detector.predict_url(u)
            results.append(res)
            
    return {
        "success": True,
        "total_scanned": len(results),
        "data": results
    }

@app.get("/api/v1/model/info")
def get_model_info():
    return {
        "success": True,
        "is_trained": detector.is_trained,
        "metrics": detector.metrics,
        "feature_importances": detector.feature_importances
    }

@app.post("/api/v1/model/retrain")
def retrain_model(payload: RetrainRequest):
    try:
        new_metrics = detector.train_model(
            n_estimators=payload.n_estimators or 100,
            max_depth=payload.max_depth or 15,
            test_size=payload.test_size or 0.2
        )
        return {
            "success": True,
            "message": "Model retrained successfully",
            "metrics": new_metrics,
            "feature_importances": detector.feature_importances
        }
    except Exception as e:
        raise HTTPException(status_code=500, detail=f"Retraining error: {str(e)}")

@app.get("/api/v1/dataset")
def get_dataset_samples(
    page: int = Query(1, ge=1),
    limit: int = Query(20, ge=1, le=100),
    search: Optional[str] = None,
    label: Optional[int] = None
):
    if not os.path.exists(DATASET_FILE):
        detector.load_or_train()
        
    df = pd.read_csv(DATASET_FILE)
    
    if search:
        df = df[df["url"].str.contains(search, case=False, na=False)]
    if label is not None and label in [0, 1]:
        df = df[df["label"] == label]
        
    total_records = len(df)
    start_idx = (page - 1) * limit
    end_idx = start_idx + limit
    
    records = df.iloc[start_idx:end_idx].to_dict(orient="records")
    
    return {
        "success": True,
        "page": page,
        "limit": limit,
        "total_records": total_records,
        "total_pages": (total_records + limit - 1) // limit,
        "data": records
    }

# Mount current directory so index.html, styles.css, app.js are served at /
single_folder = os.path.dirname(os.path.abspath(__file__))
app.mount("/", StaticFiles(directory=single_folder, html=True), name="frontend")

if __name__ == "__main__":
    import uvicorn
    uvicorn.run("app:app", host="0.0.0.0", port=8000, reload=True)

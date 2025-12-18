from fastapi import FastAPI, HTTPException, Depends, Header
from fastapi.middleware.cors import CORSMiddleware
from pydantic import BaseModel
from typing import Optional, List
import sys
import os

current_dir = os.path.dirname(os.path.abspath(__file__))
parent_dir = os.path.dirname(current_dir)
sys.path.append(parent_dir)

from database.queries import (
    get_stats, get_recent_alerts, get_top_attacking_ips,
    get_attack_types_distribution, get_blacklist,
    insert_to_blacklist, remove_from_blacklist
)
from config import API_CONFIG

app = FastAPI(
    title="SAQSHY API",
    description="Security Monitoring System API",
    version="1.0.0"
)

# CORS
app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)

# === AUTH ===
def verify_api_key(x_api_key: str = Header(...)):
    """Проверка API ключа"""
    if x_api_key not in API_CONFIG['api_keys'].values():
        raise HTTPException(status_code=401, detail="Invalid API Key")
    return x_api_key

# === MODELS ===
class BlockIPRequest(BaseModel):
    ip_address: str
    reason: str

class UnblockIPRequest(BaseModel):
    ip_address: str

# === ENDPOINTS ===

@app.get("/")
def root():
    """Корневой endpoint"""
    return {
        "service": "SAQSHY API",
        "version": "1.0.0",
        "status": "running"
    }

@app.get("/api/v1/stats")
def get_statistics(api_key: str = Depends(verify_api_key)):
    """Получить общую статистику"""
    try:
        stats = get_stats()
        return {
            "success": True,
            "data": {
                "total_attacks": stats[1],
                "total_logs": stats[0],
                "ddos_ips": stats[2]
            }
        }
    except Exception as e:
        raise HTTPException(status_code=500, detail=str(e))

@app.get("/api/v1/alerts")
def get_alerts(limit: int = 50, api_key: str = Depends(verify_api_key)):
    """Получить последние алерты"""
    try:
        alerts = get_recent_alerts(limit)
        return {
            "success": True,
            "count": len(alerts),
            "data": [
                {
                    "id": a[0],
                    "ip": a[1],
                    "attack_type": a[2],
                    "severity": a[3],
                    "detected_at": str(a[4])
                }
                for a in alerts
            ]
        }
    except Exception as e:
        raise HTTPException(status_code=500, detail=str(e))

@app.get("/api/v1/top-ips")
def get_top_ips(limit: int = 10, api_key: str = Depends(verify_api_key)):
    """Получить топ атакующих IP"""
    try:
        top_ips = get_top_attacking_ips(limit)
        return {
            "success": True,
            "data": [
                {"ip": ip, "count": count}
                for ip, count in top_ips
            ]
        }
    except Exception as e:
        raise HTTPException(status_code=500, detail=str(e))

@app.get("/api/v1/attack-types")
def get_attack_types(api_key: str = Depends(verify_api_key)):
    """Получить распределение типов атак"""
    try:
        distribution = get_attack_types_distribution()
        return {
            "success": True,
            "data": [
                {"type": attack_type, "count": count}
                for attack_type, count in distribution
            ]
        }
    except Exception as e:
        raise HTTPException(status_code=500, detail=str(e))

@app.get("/api/v1/blacklist")
def get_blacklist_ips(api_key: str = Depends(verify_api_key)):
    try:
        blacklist = get_blacklist()
        return {
            "success": True,
            "count": len(blacklist),
            "data": [
                {
                    "ip": b[0],
                    "reason": b[1],
                    "blocked_at": str(b[2])
                }
                for b in blacklist
            ]
        }
    except Exception as e:
        raise HTTPException(status_code=500, detail=str(e))

@app.post("/api/v1/blacklist/add")
def add_to_blacklist_api(request: BlockIPRequest, api_key: str = Depends(verify_api_key)):
    """Добавить IP в черный список"""
    try:
        success = insert_to_blacklist(request.ip_address, request.reason)
        if success:
            return {"success": True, "message": "IP blocked"}
        else:
            raise HTTPException(status_code=400, detail="Failed to block IP")
    except Exception as e:
        raise HTTPException(status_code=500, detail=str(e))

@app.post("/api/v1/blacklist/remove")
def remove_from_blacklist_api(request: UnblockIPRequest, api_key: str = Depends(verify_api_key)):
    """Удалить IP из черного списка"""
    try:
        success = remove_from_blacklist(request.ip_address)
        if success:
            return {"success": True, "message": "IP unblocked"}
        else:
            raise HTTPException(status_code=400, detail="Failed to unblock IP")
    except Exception as e:
        raise HTTPException(status_code=500, detail=str(e))

@app.get("/api/v1/health")
def health_check():
    return {"status": "healthy", "service": "saqshy-api"}


if __name__ == "__main__":
    import uvicorn
    uvicorn.run(
        app,
        host=API_CONFIG['host'],
        port=API_CONFIG['port'],
        log_level="info"
    )
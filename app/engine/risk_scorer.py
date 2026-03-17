from typing import List
from app.engine.anomaly_detector import Anomaly


SEVERITY_WEIGHTS = {
    "CRITICAL": 40,
    "HIGH":     25,
    "MEDIUM":   10,
    "LOW":       3
}

def calculate_user_risk_score(anomalies: List[Anomaly], user_id: str) -> dict:
    """Calculate risk score for one specific user"""
    user_anomalies = [a for a in anomalies if a.user_id == user_id]

    if not user_anomalies:
        return {"score": 0, "level": "CLEAN", "anomaly_count": 0}

    
    raw_score = sum(SEVERITY_WEIGHTS.get(a.severity, 0) for a in user_anomalies)

    
    final_score = min(raw_score, 100)

    
    if final_score >= 40:
        level = "CRITICAL"
    elif final_score >= 25:
        level = "HIGH"
    elif final_score >= 10:
        level = "MEDIUM"
    else:
        level = "LOW"

    return {
        "score": final_score,
        "level": level,
        "anomaly_count": len(user_anomalies),
        "anomalies": [a.anomaly_type for a in user_anomalies]
    }

def calculate_org_risk_summary(users: list, anomalies: List[Anomaly]) -> dict:
    """Calculate overall risk stats for the whole organization"""
    total_users = len(users)
    flagged_users = len(set(a.user_id for a in anomalies))
    clean_users = total_users - flagged_users

    
    by_severity = {"CRITICAL": 0, "HIGH": 0, "MEDIUM": 0, "LOW": 0}
    for a in anomalies:
        by_severity[a.severity] = by_severity.get(a.severity, 0) + 1

    
    by_type = {}
    for a in anomalies:
        by_type[a.anomaly_type] = by_type.get(a.anomaly_type, 0) + 1

    return {
        "total_users": total_users,
        "flagged_users": flagged_users,
        "clean_users": clean_users,
        "total_anomalies": len(anomalies),
        "by_severity": by_severity,
        "by_type": by_type,
        "risk_percentage": round((flagged_users / total_users) * 100, 1)
    }
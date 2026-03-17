import json
from groq import Groq
from app.agent.prompts import (
    SYSTEM_PROMPT,
    ANALYSIS_PROMPT_TEMPLATE,
    ORG_ANALYSIS_PROMPT
)
from app.engine.anomaly_detector import Anomaly
from app.engine.risk_scorer import calculate_user_risk_score
from dotenv import load_dotenv
import os

load_dotenv()

# Using Groq instead of OpenAI — completely free!
client = Groq(api_key=os.getenv("GROQ_API_KEY"))
MODEL = os.getenv("MODEL_NAME", "llama3-8b-8192")

def analyze_single_user(user: dict, anomalies: list) -> dict:
    """Ask the AI to analyze one specific user's access situation"""

    risk = calculate_user_risk_score(anomalies, user["user_id"])
    user_anomalies = [a for a in anomalies if a.user_id == user["user_id"]]

    anomaly_text = "\n".join([
        f"- [{a.severity}] {a.anomaly_type}: {a.description}"
        for a in user_anomalies
    ]) if user_anomalies else "No anomalies detected."

    prompt = ANALYSIS_PROMPT_TEMPLATE.format(
        user_profile=json.dumps(user, indent=2),
        anomalies=anomaly_text,
        risk_score=f"{risk['score']}/100 ({risk['level']})"
    )

    steps = [
        f"Loading profile for {user['name']} ({user['role']})",
        f"Found {len(user_anomalies)} anomaly(ies) to analyze",
        f"Risk score calculated: {risk['score']}/100 ({risk['level']})",
        "Sending to AI analyst for contextual reasoning...",
    ]

    response = client.chat.completions.create(
        model=MODEL,
        messages=[
            {"role": "system", "content": SYSTEM_PROMPT},
            {"role": "user", "content": prompt}
        ],
        temperature=0.3,
        max_tokens=800
    )

    ai_analysis = response.choices[0].message.content
    steps.append("AI analysis complete. Generating report...")

    return {
        "user": user,
        "anomalies": [
            {
                "type": a.anomaly_type,
                "severity": a.severity,
                "description": a.description,
                "affected_systems": a.affected_systems,
                "recommendation": a.recommendation
            }
            for a in user_anomalies
        ],
        "risk_score": risk,
        "ai_analysis": ai_analysis,
        "agent_steps": steps,
        "tokens_used": response.usage.total_tokens
    }

def analyze_organization(users: list, anomalies: list, org_summary: dict) -> dict:
    """Ask the AI for an executive level analysis of the whole organization"""

    user_risks = []
    for user in users:
        risk = calculate_user_risk_score(anomalies, user["user_id"])
        if risk["score"] > 0:
            user_risks.append({
                "name": user["name"],
                "role": user["role"],
                "score": risk["score"],
                "level": risk["level"]
            })

    top_risks = sorted(user_risks, key=lambda x: x["score"], reverse=True)[:5]

    prompt = ORG_ANALYSIS_PROMPT.format(
        org_summary=json.dumps(org_summary, indent=2),
        top_risk_users=json.dumps(top_risks, indent=2),
        anomaly_breakdown=json.dumps(org_summary.get("by_type", {}), indent=2)
    )

    response = client.chat.completions.create(
        model=MODEL,
        messages=[
            {"role": "system", "content": SYSTEM_PROMPT},
            {"role": "user", "content": prompt}
        ],
        temperature=0.3,
        max_tokens=1000
    )

    return {
        "org_summary": org_summary,
        "top_risk_users": top_risks,
        "ai_analysis": response.choices[0].message.content,
        "tokens_used": response.usage.total_tokens
    }

def answer_question(question: str, users: list, anomalies: list) -> str:
    """Natural language Q&A — user asks a question, AI answers using real data"""

    context = f"""
    Current user access inventory: {json.dumps(users, indent=2)}

    Currently detected anomalies: {json.dumps([
        {"user": a.user_name, "type": a.anomaly_type,
         "severity": a.severity, "systems": a.affected_systems}
        for a in anomalies
    ], indent=2)}
    """

    response = client.chat.completions.create(
        model=MODEL,
        messages=[
            {"role": "system", "content": SYSTEM_PROMPT},
            {"role": "user", "content": f"""
                Using the following access inventory data answer this question:

                Question: {question}

                Data context:
                {context}

                Be specific and reference actual users and systems from the data.
            """}
        ],
        temperature=0.3,
        max_tokens=600
    )

    return response.choices[0].message.content
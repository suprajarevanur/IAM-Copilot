import gradio as gr
import sys
sys.path.insert(0, ".")

from app.engine.anomaly_detector import detect_anomalies, load_data
from app.engine.risk_scorer import calculate_user_risk_score, calculate_org_risk_summary
from app.agent.analyzer import analyze_single_user, analyze_organization, answer_question

# Load data once
users = load_data("app/data/users.json")
policies = load_data("app/data/policies.json")
anomalies = detect_anomalies(users, policies)
org_summary = calculate_org_risk_summary(users, anomalies)

def show_dashboard():
    output = "# 🔐 IAM Copilot Dashboard\n\n"
    output += f"**Total Users:** {org_summary['total_users']}\n\n"
    output += f"**Flagged Users:** {org_summary['flagged_users']}\n\n"
    output += f"**Risk Percentage:** {org_summary['risk_percentage']}%\n\n"
    output += f"**Total Anomalies:** {org_summary['total_anomalies']}\n\n"
    output += "---\n\n"
    output += "## Anomalies by Severity\n\n"
    sev = org_summary["by_severity"]
    output += f"🔴 CRITICAL: {sev.get('CRITICAL', 0)}\n\n"
    output += f"🟠 HIGH: {sev.get('HIGH', 0)}\n\n"
    output += f"🟡 MEDIUM: {sev.get('MEDIUM', 0)}\n\n"
    output += f"🟢 LOW: {sev.get('LOW', 0)}\n\n"
    output += "---\n\n"
    output += "## All Detected Anomalies\n\n"
    for a in sorted(anomalies, key=lambda x:
                    {"CRITICAL":0,"HIGH":1,"MEDIUM":2,"LOW":3}[x.severity]):
        icon = {"CRITICAL":"🔴","HIGH":"🟠","MEDIUM":"🟡","LOW":"🟢"}[a.severity]
        output += f"{icon} **{a.severity}** — {a.user_name} — {a.anomaly_type}\n\n"
        output += f"- {a.description}\n\n"
        output += f"- **Fix:** {a.recommendation}\n\n"
    return output

def analyze_user(user_name):
    user = next(u for u in users if u["name"] == user_name)
    risk = calculate_user_risk_score(anomalies, user["user_id"])

    basic_info = f"**Role:** {user['role']}\n\n"
    basic_info += f"**Department:** {user['department']}\n\n"
    basic_info += f"**Status:** {user['employment_status'].upper()}\n\n"
    basic_info += f"**Last login:** {user['last_login_days_ago']} days ago\n\n"
    basic_info += f"**Risk Score:** {risk['score']}/100 ({risk['level']})\n\n"
    basic_info += f"**Access:** {', '.join(user['access'])}\n\n"

    result = analyze_single_user(user, anomalies)

    agent_trace = "## 🔍 Agent Trace\n\n"
    for i, step in enumerate(result["agent_steps"], 1):
        agent_trace += f"**Step {i}:** {step}\n\n"

    ai_report = "## 🤖 AI Analyst Report\n\n"
    ai_report += result["ai_analysis"]

    return basic_info, agent_trace + "\n\n" + ai_report

def org_review():
    result = analyze_organization(users, anomalies, org_summary)
    output = "## 📋 CISO Level Summary\n\n"
    output += result["ai_analysis"]
    output += "\n\n---\n\n## Top Risk Users\n\n"
    for u in result["top_risk_users"]:
        output += f"**{u['name']}** — {u['role']} — Risk: {u['score']}/100 ({u['level']})\n\n"
    return output

def chat(question):
    if not question.strip():
        return "Please type a question!"
    answer = answer_question(question, users, anomalies)
    return answer

# Build the app
user_names = [u["name"] for u in users]

with gr.Blocks(title="IAM Copilot", theme=gr.themes.Soft()) as app:
    gr.Markdown("# 🔐 IAM Threat & Access Review Copilot")
    gr.Markdown("AI-powered identity risk detection for enterprise security teams")

    with gr.Tab("📊 Dashboard"):
        dash_btn = gr.Button("Load Dashboard", variant="primary")
        dash_output = gr.Markdown()
        dash_btn.click(show_dashboard, outputs=dash_output)

    with gr.Tab("👤 User Analysis"):
        user_dropdown = gr.Dropdown(
            choices=user_names,
            label="Select a user",
            value=user_names[0]
        )
        analyze_btn = gr.Button("🤖 Run AI Analysis", variant="primary")
        user_info = gr.Markdown(label="User Info")
        ai_output = gr.Markdown(label="AI Analysis")
        analyze_btn.click(
            analyze_user,
            inputs=user_dropdown,
            outputs=[user_info, ai_output]
        )

    with gr.Tab("🏢 Org Review"):
        org_btn = gr.Button("🏢 Run Organization Review", variant="primary")
        org_output = gr.Markdown()
        org_btn.click(org_review, outputs=org_output)

    with gr.Tab("💬 Ask the Copilot"):
        gr.Markdown("Ask any question about your access data in plain English.")
        gr.Markdown("**Examples:** Who is the highest risk user? | Which terminated users have active access? | What should I fix first?")
        question_input = gr.Textbox(
            placeholder="Type your question here...",
            label="Your question"
        )
        ask_btn = gr.Button("Ask", variant="primary")
        chat_output = gr.Markdown()
        ask_btn.click(chat, inputs=question_input, outputs=chat_output)

app.launch()
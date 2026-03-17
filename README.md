# IAM Copilot

An AI-powered Identity and Access Management copilot that automatically reviews user access, detects security risks, and generates remediation reports.

## What it does

Most companies review user access manually using spreadsheets. This tool automates that process using AI. It scans your user access inventory and flags problems like terminated employees who still have system access, over-privileged accounts, and stale accounts that nobody has logged into in weeks.

The AI agent then reasons through each finding and explains the business risk in plain English, exactly the way a senior IAM analyst would in a real security review.

## Features

- Detects terminated users with active access
- Flags over-privileged accounts based on RBAC policies
- Identifies stale accounts inactive for 30 or more days
- Catches orphaned access left over after role changes
- Scores each user from 0 to 100 based on risk level
- Lets you ask questions about your access data in plain English
- Generates executive-level organization risk summaries

## Tech stack

Python, Groq, Llama 3.3 70B, Gradio, SQLite

## How to run
```bash
git clone https://github.com/YOUR_USERNAME/iam-copilot
cd iam-copilot
python3 -m venv .venv
source .venv/bin/activate
pip install -r requirements.txt
cp .env.example .env
python3 app/ui/gradio_app.py
'''

Add your Groq API key to the .env file. Get a free key at console.groq.com.

## Security concepts covered

- Role Based Access Control
- Least Privilege Principle
- Zero Trust Security
- Joiner Mover Leaver workflow
- Separation of Duties
- Identity Governance

## What I learned

Building this taught me how IAM analysts think about identity risk. The hardest part was designing the policy engine that compares each user's actual access against what their role should allow. I also learned how to connect an LLM to structured security data so it can reason about real findings rather than just answer generic questions.
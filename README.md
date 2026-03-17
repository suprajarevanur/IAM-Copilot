# IAM Copilot

An AI-powered Identity and Access Management copilot
that automatically reviews user access, detects security risks,
and generates remediation reports — the way a senior IAM analyst would.

## What it does

Most companies review user access manually using spreadsheets.
This tool automates that process using AI.

It scans your user access inventory and flags problems like:
- Terminated employees who still have system access
- Over-privileged accounts with more access than their role needs
- Stale accounts nobody has logged into in over 30 days
- Orphaned access left over after someone changed roles

The AI agent then reasons through each finding and explains
the business risk in plain English.

## Features

- Detects terminated users with active access
- Flags over-privileged accounts based on RBAC policies
- Identifies stale accounts inactive for 30 or more days
- Catches orphaned access after role changes
- Scores each user from 0 to 100 based on risk level
- Lets you ask questions about your data in plain English
- Generates executive level organization risk summaries

## Tech stack

- Python
- Groq API with Llama 3.3 70B
- Gradio
- SQLite

## How to run

1. Clone the repo
2. Run python3 -m venv .venv
3. Run source .venv/bin/activate
4. Run pip install -r requirements.txt
5. Copy .env.example to .env
6. Add your free Groq API key from console.groq.com
7. Run python3 app/ui/gradio_app.py

## Security concepts covered

- Role Based Access Control
- Least Privilege Principle
- Zero Trust Security
- Joiner Mover Leaver workflow
- Separation of Duties
- Identity Governance

## What I learned

Building this taught me how IAM analysts think about identity risk.
The hardest part was designing the policy engine that compares
each user's actual access against what their role should allow.
I also learned how to connect an LLM to structured security data
so it can reason about real findings rather than just answer
generic questions.
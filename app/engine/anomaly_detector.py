# anomaly_detector.py
# This is the brain that finds security problems in user access data
# Think of it like a security analyst reading through a spreadsheet
# and highlighting anything suspicious

import json
from dataclasses import dataclass, field
from typing import List

@dataclass
class Anomaly:
    user_id: str
    user_name: str
    anomaly_type: str
    description: str
    severity: str
    affected_systems: List[str] = field(default_factory=list)
    recommendation: str = ""

def load_data(path: str) -> dict:
    with open(path, "r") as f:
        return json.load(f)

def detect_anomalies(users: list, policies: dict) -> List[Anomaly]:
    anomalies = []

    stale_threshold = policies["stale_account_threshold_days"]
    sensitive_systems = policies["sensitive_systems"]
    role_rules = policies["role_access_rules"]

    for user in users:
        name = user["name"]
        uid = user["user_id"]
        role = user["role"]
        access = user["access"]
        status = user["employment_status"]
        last_login = user["last_login_days_ago"]
        role_changed = user["role_changed_days_ago"]

        # ── CHECK 1: Terminated users with active access ──────────────
        # Most critical risk — fired employee who can still log in
        if status == "terminated":
            anomalies.append(Anomaly(
                user_id=uid,
                user_name=name,
                anomaly_type="TERMINATED_ACTIVE_ACCOUNT",
                description=f"{name} is terminated but still has "
                            f"{len(access)} active system access(es). "
                            f"Last login was {last_login} days ago.",
                severity="CRITICAL",
                affected_systems=access,
                recommendation="Immediately disable all access. Escalate to "
                               "IT and HR for emergency account deprovisioning."
            ))

        # ── CHECK 2: Stale accounts ───────────────────────────────────
        # Accounts not used in 30+ days are a security risk
        elif last_login > stale_threshold:
            anomalies.append(Anomaly(
                user_id=uid,
                user_name=name,
                anomaly_type="STALE_ACCOUNT",
                description=f"{name} has not logged in for {last_login} days "
                            f"(threshold: {stale_threshold} days).",
                severity="HIGH" if last_login > 60 else "MEDIUM",
                affected_systems=access,
                recommendation="Contact user's manager to confirm employment. "
                               "If no response in 5 days, suspend account."
            ))

        # ── CHECK 3: Over-privileged accounts ─────────────────────────
        # Does this person have access they shouldn't have?
        if role in role_rules:
            forbidden = role_rules[role].get("forbidden", [])
            violations = [s for s in access if s in forbidden]

            if violations:
                anomalies.append(Anomaly(
                    user_id=uid,
                    user_name=name,
                    anomaly_type="OVER_PRIVILEGED",
                    description=f"{name} ({role}) has access to "
                                f"{len(violations)} forbidden system(s): "
                                f"{', '.join(violations)}.",
                    severity="HIGH",
                    affected_systems=violations,
                    recommendation=f"Remove access to: {', '.join(violations)}."
                ))

        # ── CHECK 4: Orphaned access after role change ────────────────
        # When someone changes roles, old access should be removed
        if role_changed and role_changed <= 90:
            if role in role_rules:
                allowed = role_rules[role].get("allowed", [])
                orphaned = [s for s in access if s not in allowed]

                if orphaned:
                    anomalies.append(Anomaly(
                        user_id=uid,
                        user_name=name,
                        anomaly_type="ORPHANED_ACCESS",
                        description=f"{name} changed roles {role_changed} days ago "
                                    f"but still has {len(orphaned)} access(es) "
                                    f"from previous role: {', '.join(orphaned)}.",
                        severity="MEDIUM",
                        affected_systems=orphaned,
                        recommendation="Remove all access not required for current role."
                    ))

        # ── CHECK 5: Sensitive system exposure ────────────────────────
        sensitive_exposure = [s for s in access if s in sensitive_systems]
        non_sensitive_roles = ["Marketing Manager", "Legal Counsel", "HR Coordinator"]

        if role in non_sensitive_roles and sensitive_exposure:
            already_flagged = any(
                a.user_id == uid and a.anomaly_type == "OVER_PRIVILEGED"
                for a in anomalies
            )
            if not already_flagged:
                anomalies.append(Anomaly(
                    user_id=uid,
                    user_name=name,
                    anomaly_type="SENSITIVE_SYSTEM_EXPOSURE",
                    description=f"{name} ({role}) has access to sensitive "
                                f"systems: {', '.join(sensitive_exposure)}.",
                    severity="MEDIUM",
                    affected_systems=sensitive_exposure,
                    recommendation="Review business justification for this access."
                ))

    return anomalies
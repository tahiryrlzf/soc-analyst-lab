from app.constants import PRIVILEGED_USERS, SEV_ORDER


def wazuh_base_severity(rule_level: int) -> str:
    if rule_level >= 12:
        return "critical"
    if rule_level >= 8:
        return "high"
    if rule_level >= 5:
        return "medium"
    return "low"


def compute_severity(*, allowlisted, abuse_checked, abuse_score, occurrences, targeted_user, login_success,
                     otx_pulses=-1):
    if allowlisted:
        return "low", "IP de confiance (allowlist) : activité probablement légitime."
    if login_success == 1:
        return "critical", "Connexion SSH réussie depuis cette IP : compromission possible, à traiter en priorité."

    otx_known = otx_pulses is not None and otx_pulses >= 0
    points = 0
    reasons = []
    if abuse_checked:
        if abuse_score >= 75:
            points += 3
            reasons.append(f"réputation très mauvaise (AbuseIPDB {abuse_score}%)")
        elif abuse_score >= 50:
            points += 2
            reasons.append(f"réputation mauvaise (AbuseIPDB {abuse_score}%)")
        elif abuse_score >= 10:
            points += 1
            reasons.append(f"réputation douteuse (AbuseIPDB {abuse_score}%)")
        else:
            reasons.append(f"aucune réputation négative connue (AbuseIPDB {abuse_score}%)")
    elif otx_known:
        # Secours AlienVault OTX : score OTX sans mention de secours
        if otx_pulses >= 10:
            points += 2
            reasons.append(f"réputation très mauvaise (OTX : {otx_pulses} pulse(s))")
        elif otx_pulses >= 3:
            points += 1
            reasons.append(f"réputation douteuse (OTX : {otx_pulses} pulse(s))")
        else:
            reasons.append(f"peu d'indices de menace connus (OTX : {otx_pulses} pulse(s))")
    else:
        reasons.append("réputation non vérifiée")

    if occurrences >= 10:
        points += 1
        reasons.append(f"activité répétée ({occurrences} alertes)")
    if (targeted_user or "").lower() in PRIVILEGED_USERS:
        points += 1
        reasons.append(f"compte privilégié ciblé ({targeted_user})")

    if points >= 3:
        severity = "high"
    elif points >= 1:
        severity = "medium"
    else:
        severity = "low"

    if not abuse_checked and not otx_known and severity == "low":
        severity = "medium"

    text = "; ".join(reasons)
    return severity, text[0].upper() + text[1:] + "."


def merge_wazuh_and_script_severity(*, rule_level, allowlisted, abuse_checked, abuse_score,
                                     occurrences, targeted_user, login_success, otx_pulses=-1):
    if allowlisted:
        _, reason = compute_severity(
            allowlisted=True,
            abuse_checked=abuse_checked,
            abuse_score=abuse_score,
            occurrences=occurrences,
            targeted_user=targeted_user,
            login_success=login_success,
            otx_pulses=otx_pulses,
        )
        return "low", f"Niveau Wazuh : {rule_level}. " + reason

    base_sev = wazuh_base_severity(rule_level)
    calc_sev, calc_reason = compute_severity(
        allowlisted=False,
        abuse_checked=abuse_checked,
        abuse_score=abuse_score,
        occurrences=occurrences,
        targeted_user=targeted_user,
        login_success=login_success,
        otx_pulses=otx_pulses,
    )
    if SEV_ORDER[calc_sev] > SEV_ORDER[base_sev]:
        return calc_sev, calc_reason
    return base_sev, f"Niveau Wazuh : {rule_level}. " + calc_reason

import csv
import json
from collections import Counter
from colorama import Fore, Style, init

# Initialize Colorama
init(autoreset=True)


# =====================================
# SECURITY SUMMARY
# =====================================

def print_summary(summary):

    print(Fore.CYAN + Style.BRIGHT)
    print("=" * 50)
    print("          SECURITY SUMMARY")
    print("=" * 50)

    print(f"Total Authentication Logs : {summary['total_auth_logs']}")
    print(f"Successful Logins         : {summary['successful_logins']}")
    print(f"Failed Logins             : {summary['failed_logins']}")
    print(f"Unique Authentication IPs : {summary['unique_auth_ips']}")
    print(f"Web Requests              : {summary['web_requests']}")

    print("=" * 50)


# =====================================
# BRUTE FORCE ALERTS
# =====================================

def print_bruteforce_alerts(alerts):

    print(Fore.RED + Style.BRIGHT)
    print("\n" + "=" * 50)
    print("        BRUTE FORCE ALERTS")
    print("=" * 50)

    if not alerts:
        print(Fore.GREEN + "No brute-force attacks detected.")
        return

    for alert in alerts:

        attempts = alert["failed_attempts"]

        if attempts >= 50:
            severity = "HIGH"
            color = Fore.RED
        elif attempts >= 20:
            severity = "MEDIUM"
            color = Fore.YELLOW
        else:
            severity = "LOW"
            color = Fore.GREEN

        print(color + f"[{severity}] {alert['alert']}")
        print(f"IP Address      : {alert['ip']}")
        print(f"Failed Attempts : {attempts}")
        print("-" * 50)


# =====================================
# WEB ALERTS
# =====================================

def print_web_alerts(attacks):

    print(Fore.YELLOW + Style.BRIGHT)
    print("\n" + "=" * 50)
    print("           WEB ALERTS")
    print("=" * 50)

    if not attacks:
        print(Fore.GREEN + "No suspicious web activity detected.")
        return

    grouped = Counter()

    for attack in attacks:
        key = (
            attack["ip"],
            attack["url"],
            attack["status"]
        )
        grouped[key] += 1

    for (ip, url, status), count in grouped.items():

        print(Fore.YELLOW + "[WARNING] Unauthorized Access Attempt")
        print(f"IP Address : {ip}")
        print(f"URL        : {url}")
        print(f"Status Code: {status}")
        print(f"Occurrences: {count}")
        print("-" * 50)


# =====================================
# EXPORT JSON
# =====================================

def export_json(filename, summary, brute_alerts, web_alerts):

    report = {
        "summary": summary,
        "brute_force_alerts": brute_alerts,
        "web_alerts": web_alerts
    }

    with open(filename, "w") as file:
        json.dump(report, file, indent=4)

    print(Fore.GREEN + f"\n✓ JSON report saved as '{filename}'")


# =====================================
# EXPORT CSV
# =====================================

def export_csv(filename, brute_alerts, web_alerts):

    with open(filename, "w", newline="") as file:

        writer = csv.writer(file)

        writer.writerow([
            "Alert Type",
            "IP Address",
            "URL",
            "Status",
            "Failed Attempts"
        ])

        for alert in brute_alerts:
            writer.writerow([
                alert["alert"],
                alert["ip"],
                "",
                "",
                alert["failed_attempts"]
            ])

        for attack in web_alerts:
            writer.writerow([
                attack["alert"],
                attack["ip"],
                attack["url"],
                attack["status"],
                ""
            ])

    print(Fore.GREEN + f"✓ CSV report saved as '{filename}'")


# =====================================
# RISK SCORE
# =====================================

def calculate_risk_score(summary, brute_alerts, web_alerts):

    score = 0

    # Failed logins
    score += summary["failed_logins"] * 2

    # Brute force alerts
    score += len(brute_alerts) * 20

    # Web attacks
    score += len(web_alerts)

    # Maximum score
    if score > 100:
        score = 100

    return score
# =====================================
# DISPLAY RISK SCORE
# =====================================

def print_risk_score(summary, brute_alerts, web_alerts):

    risk_score = calculate_risk_score(
        summary,
        brute_alerts,
        web_alerts
    )

    print(f"\nRisk Score : {risk_score}/100")

    if risk_score >= 80:
        print(Fore.RED + Style.BRIGHT + "Overall Risk : CRITICAL")

    elif risk_score >= 60:
        print(Fore.RED + Style.BRIGHT + "Overall Risk : HIGH")

    elif risk_score >= 40:
        print(Fore.YELLOW + Style.BRIGHT + "Overall Risk : MEDIUM")

    else:
        print(Fore.GREEN + Style.BRIGHT + "Overall Risk : LOW")
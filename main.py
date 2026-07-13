from parser import parse_auth_log, parse_access_log

from detector import (
    detect_failed_logins,
    detect_bruteforce,
    detect_web_attacks,
    generate_summary,
)

from report import (
    print_summary,
    print_bruteforce_alerts,
    print_web_alerts,
    export_json,
    export_csv,
)


def main():
    # Parse log files
    auth_logs = parse_auth_log("logs/auth.log")
    access_logs = parse_access_log("logs/access.log")

    # Detection
    failed_logins = detect_failed_logins(auth_logs)
    brute_alerts = detect_bruteforce(auth_logs)
    web_alerts = detect_web_attacks(access_logs)
    summary = generate_summary(auth_logs, access_logs)

    # Results
    print("\nFAILED LOGIN COUNT")
    print("=" * 30)
    print(failed_logins)

    print_bruteforce_alerts(brute_alerts)
    print_web_alerts(web_alerts)
    print_summary(summary)

    # Export reports
    export_json(
        "security_report.json",
        summary,
        brute_alerts,
        web_alerts,
    )

    export_csv(
        "security_report.csv",
        brute_alerts,
        web_alerts,
    )


if __name__ == "__main__":
    main()
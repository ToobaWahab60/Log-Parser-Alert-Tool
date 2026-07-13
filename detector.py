from collections import Counter
from config import FAILED_LOGIN_THRESHOLD



# ==================================
# AUTHENTICATION ATTACK DETECTION
# ==================================

def detect_failed_logins(auth_logs):

    """
    Count failed login attempts by IP
    """

    failed_attempts = Counter()


    for log in auth_logs:

        if log["status"] == "failed":

            failed_attempts[log["ip"]] += 1


    return failed_attempts
from collections import Counter


def login_timeline(auth_logs):

    timeline = Counter()

    for log in auth_logs:

        hour = log["time"][:2]

        timeline[hour] += 1

    return timeline




def detect_bruteforce(auth_logs):

    """
    Detect brute force attacks
    """

    failed_attempts = detect_failed_logins(auth_logs)


    alerts = []


    for ip, count in failed_attempts.items():

        if count >= FAILED_LOGIN_THRESHOLD:

            alerts.append({

                "alert": "Possible Brute Force Attack",

                "ip": ip,

                "failed_attempts": count

            })


    return alerts





# ==================================
# WEB ATTACK DETECTION
# ==================================


def detect_web_attacks(access_logs):

    """
    Detect suspicious HTTP responses
    """

    suspicious = []


    for log in access_logs:


        if log["status_code"] in ["401", "403"]:


            suspicious.append({

                "alert": "Unauthorized Access Attempt",

                "ip": log["ip"],

                "url": log["url"],

                "status": log["status_code"]

            })


    return suspicious





# ==================================
# SECURITY SUMMARY
# ==================================


def generate_summary(auth_logs, access_logs):


    failed = 0
    success = 0


    for log in auth_logs:


        if log["status"] == "failed":

            failed += 1


        else:

            success += 1



    summary = {


        "total_auth_logs": len(auth_logs),

        "successful_logins": success,

        "failed_logins": failed,

        "unique_auth_ips": len(set(
            log["ip"] for log in auth_logs
        )),

        "web_requests": len(access_logs)

    }


    return summary
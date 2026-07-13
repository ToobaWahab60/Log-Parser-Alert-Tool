import re


# ==========================
# AUTH LOG PARSER
# ==========================

FAILED_LOGIN_PATTERN = re.compile(
    r"^(?P<date>\w+\s+\d+\s+\d+:\d+:\d+).*Failed password for (?P<username>\S+) from (?P<ip>\d+\.\d+\.\d+\.\d+)"
)


SUCCESS_LOGIN_PATTERN = re.compile(
    r"^(?P<date>\w+\s+\d+\s+\d+:\d+:\d+).*Accepted password for (?P<username>\S+) from (?P<ip>\d+\.\d+\.\d+\.\d+)"
)



def parse_auth_log(file_path):
    """
    Parse Linux authentication logs
    """

    logs = []


    with open(file_path, "r") as file:

        for line in file:

            line = line.strip()


            # Failed login check
            failed_match = FAILED_LOGIN_PATTERN.search(line)

            if failed_match:

                logs.append({

                    "type": "authentication",
                    "date": failed_match.group("date"),
                    "username": failed_match.group("username"),
                    "ip": failed_match.group("ip"),
                    "status": "failed"

                })

                continue



            # Successful login check
            success_match = SUCCESS_LOGIN_PATTERN.search(line)

            if success_match:

                logs.append({

                    "type": "authentication",
                    "date": success_match.group("date"),
                    "username": success_match.group("username"),
                    "ip": success_match.group("ip"),
                    "status": "success"

                })


    return logs





# ==========================
# ACCESS LOG PARSER
# ==========================


ACCESS_LOG_PATTERN = re.compile(
    r'(?P<ip>\d+\.\d+\.\d+\.\d+).*"(?P<method>[A-Z]+) (?P<url>\S+).*" (?P<status>\d+)'
)



def parse_access_log(file_path):

    """
    Parse Web server access logs
    """

    logs = []


    with open(file_path, "r") as file:

        for line in file:

            match = ACCESS_LOG_PATTERN.search(line)


            if match:

                logs.append({

                    "type": "web",
                    "ip": match.group("ip"),
                    "method": match.group("method"),
                    "url": match.group("url"),
                    "status_code": match.group("status")

                })


    return logs
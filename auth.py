import requests


def perform_login(session, login_url, username, password,
                  username_field="username",
                  password_field="password",
                  extra_data=None,
                  log_callback=None):
    """
    Perform POST login and maintain session.
    """

    if not login_url:
        return False

    data = {
        username_field: username,
        password_field: password
    }

    if extra_data:
        data.update(extra_data)

    try:
        response = session.post(login_url, data=data, timeout=10)

        if response.status_code == 200:
            if log_callback:
                log_callback("[+] Login request sent successfully\n")

            # Basic success heuristic (can be improved)
            if "logout" in response.text.lower() or "dashboard" in response.text.lower():
                if log_callback:
                    log_callback("[+] Login appears successful\n")
                return True
            else:
                if log_callback:
                    log_callback("[!] Login response received but success not confirmed\n")
                return True  # still proceed with session

        else:
            if log_callback:
                log_callback(f"[!] Login failed (HTTP {response.status_code})\n")
            return False

    except Exception as e:
        if log_callback:
            log_callback(f"[!] Login error: {e}\n")
        return False

from plugins.plugin_base import BasePlugin


class ClickjackingPlugin(BasePlugin):

    name = "Clickjacking Detector"
    description = "Detects missing X-Frame-Options header"

    def run(self, session, url, log):

        findings = []

        try:
            response = session.get(url, timeout=5)

            if "X-Frame-Options" not in response.headers:
                findings.append({
                    "type": "Clickjacking Vulnerability",
                    "severity": "Medium",
                    "parameter": "Header",
                    "url": url
                })

                log("   [+] Clickjacking risk detected\n")

        except Exception:
            pass

        return findings

from core.logger import log_info
from core.modules.cors_module import CORSModule
from core.modules.idor_module import IDORModule
from core.modules.idor_v2 import IDORv2Module


class ModuleRunner:

    def __init__(self, request_engine):
        self.request_engine = request_engine

    def run_modules(self, url):

        findings = []

        log_info("[ModuleRunner] Running external modules")

        # ---- CORS Module ----
        try:
            cors = CORSModule(self.request_engine)
            findings.extend(cors.detect(url))
        except Exception as e:
            log_info(f"[ModuleRunner] CORSModule error: {e}")

        # ---- IDOR Module (v1) ----
        try:
            idor = IDORModule(self.request_engine)
            findings.extend(idor.detect(url))
        except Exception as e:
            log_info(f"[ModuleRunner] IDORModule error: {e}")

        # ---- IDOR Module v2 (Cookie-aware / Differential) ----
        try:
            idor_v2 = IDORv2Module(self.request_engine)
            findings.extend(idor_v2.run(url))
        except Exception as e:
            log_info(f"[ModuleRunner] IDORv2Module error: {e}")

        return findings
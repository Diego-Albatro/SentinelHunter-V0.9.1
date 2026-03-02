from core.modules.cors_module import CORSModule
from core.modules.idor_module import IDORModule


class ModuleRunner:

    def __init__(self, request_engine):
        self.request_engine = request_engine

    def run_modules(self, url):

        findings = []

        # ---- CORS Module ----
        cors = CORSModule(self.request_engine)
        findings.extend(cors.detect(url))

        # ---- IDOR Module ----
        idor = IDORModule(self.request_engine)
        findings.extend(idor.detect(url))

        return findings
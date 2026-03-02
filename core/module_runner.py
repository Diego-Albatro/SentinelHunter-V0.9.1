# core/module_runner.py

from core.logger import log_info

from core.modules.cors_module import CORSModule
from core.modules.idor_module import IDORModule
from core.modules.idor_v2 import IDORv2Module


class ModuleRunner:
    def __init__(self, request_engine):
        self.request_engine = request_engine

    def _safe_extend(self, findings, new_items, module_name):
        if not new_items:
            log_info(f"[ModuleRunner] {module_name} returned no findings")
            return
        if not isinstance(new_items, list):
            log_info(f"[ModuleRunner] {module_name} returned non-list ({type(new_items)}), skipping")
            return
        findings.extend(new_items)

    def _run_module(self, module_obj, url, name):
        """
        Supports modules exposing any of: detect(url), run(url), execute(url), scan(url)
        """
        entrypoints = ["detect", "run", "execute", "scan"]

        for fn in entrypoints:
            if hasattr(module_obj, fn) and callable(getattr(module_obj, fn)):
                log_info(f"[ModuleRunner] Running {name}.{fn}()")
                result = getattr(module_obj, fn)(url)
                self._safe_extend(findings=self._current_findings, new_items=result, module_name=name)
                log_info(f"[ModuleRunner] Finished {name}.{fn}()")
                return

        raise AttributeError(f"{name} has no supported entrypoint: {entrypoints}")

    def run_modules(self, url):
        self._current_findings = []
        findings = self._current_findings

        # ---- CORS Module ----
        try:
            log_info("[ModuleRunner] Running CORSModule")
            cors = CORSModule(self.request_engine)
            self._run_module(cors, url, "CORSModule")
        except Exception as e:
            log_info(f"[ModuleRunner] CORSModule failed: {e}")

        # ---- IDOR Module ----
        try:
            log_info("[ModuleRunner] Running IDORModule")
            idor = IDORModule(self.request_engine)
            self._run_module(idor, url, "IDORModule")
        except Exception as e:
            log_info(f"[ModuleRunner] IDORModule failed: {e}")

        # ---- IDOR v2 Module ----
        try:
            log_info("[ModuleRunner] Running IDORv2Module")
            idor_v2 = IDORv2Module(self.request_engine)
            self._run_module(idor_v2, url, "IDORv2Module")
        except Exception as e:
            log_info(f"[ModuleRunner] IDORv2Module failed: {e}")

        return findings
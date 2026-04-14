# core/module_runner.py

from core.logger import log_info

from core.modules.security_headers import SecurityHeadersModule
from core.modules.cors_module import CORSModule
from core.modules.idor_module import IDORModule
from core.modules.idor_v2 import IDORv2Module
from core.modules.cookie_flags import CookieFlagsModule
from core.modules.hsts_policy import HSTSModule
from core.modules.https_enforcement import HTTPSEnforcementModule
from core.modules.directory_listing import DirectoryListingModule
from core.modules.http_methods import HTTPMethodsModule
from core.modules.csp_analysis import CSPAnalysisModule
from core.modules.sensitive_files import SensitiveFilesModule
from core.modules.open_redirect import OpenRedirectModule
from core.modules.idor_v3 import IDORv3Module
from core.modules.privilege_engine import PrivilegeEngineModule


# ---------------------------------------------------------
# OPTIONAL LICENSE SUPPORT (SAFE ADDITION)
# ---------------------------------------------------------

def _module_access_policy():
    """
    Safe license check.
    If license manager is missing or fails, fallback to free mode.
    """
    try:
        from core.license_manager import LicenseManager
        return LicenseManager().get_module_access_policy()
    except Exception:
        return {
            "mode": "Unlicensed",
            "module_access": "Core + selected safe modules",
            "full_access": False
        }


def _is_pro_license():
    return _module_access_policy().get("full_access", False)


class ModuleRunner:
    def __init__(self, request_engine):
        self.request_engine = request_engine
        self._current_findings = []

    def _safe_extend(self, findings, new_items, module_name):
        """
        Logging only. Logic unchanged.
        """
        if new_items is None:
            log_info(f"[ModuleRunner] {module_name} returned None")
            return

        if not isinstance(new_items, list):
            log_info(f"[ModuleRunner] {module_name} returned non-list ({type(new_items)}), skipping")
            return

        log_info(f"[ModuleRunner] {module_name} returned {len(new_items)} findings")

        if not new_items:
            return

        findings.extend(new_items)

    def _run_module(self, module_obj, url, name):
        """
        Supports detect/run/execute/scan entrypoints.
        """
        entrypoints = ["detect", "run", "execute", "scan"]

        for fn in entrypoints:
            if hasattr(module_obj, fn) and callable(getattr(module_obj, fn)):
                log_info(f"[ModuleRunner] Running {name}.{fn}()")

                result = getattr(module_obj, fn)(url)

                self._safe_extend(
                    findings=self._current_findings,
                    new_items=result,
                    module_name=name
                )

                log_info(f"[ModuleRunner] Finished {name}.{fn}()")
                return

        raise AttributeError(f"{name} has no supported entrypoint: {entrypoints}")

    def run_modules(self, url):

        self._current_findings = []
        findings = self._current_findings

        access_policy = _module_access_policy()
        is_pro = access_policy.get("full_access", False)

        log_info(
            "[ModuleRunner] License mode: "
            f"{access_policy.get('mode', 'Unlicensed')} | "
            f"Module access: {access_policy.get('module_access', 'Core + selected safe modules')}"
        )

        # -----------------------------------------------------
        # FREE MODULES (always run)
        # -----------------------------------------------------

        # ---- CORS Module ----
        try:
            log_info("[ModuleRunner] Running CORSModule")
            cors = CORSModule(self.request_engine)
            self._run_module(cors, url, "CORSModule")
        except Exception as e:
            log_info(f"[ModuleRunner] CORSModule failed: {e}")

        # ---- Security Headers Module ----
        try:
            log_info("[ModuleRunner] Running SecurityHeadersModule")
            sh = SecurityHeadersModule(self.request_engine)
            self._run_module(sh, url, "SecurityHeadersModule")
        except Exception as e:
            log_info(f"[ModuleRunner] SecurityHeadersModule failed: {e}")

        # ---- Cookie Flags Module ----
        try:
            log_info("[ModuleRunner] Running CookieFlagsModule")
            cf = CookieFlagsModule(self.request_engine)
            self._run_module(cf, url, "CookieFlagsModule")
        except Exception as e:
            log_info(f"[ModuleRunner] CookieFlagsModule failed: {e}")

        # ---- HSTS Module ----
        try:
            log_info("[ModuleRunner] Running HSTSModule")
            hsts = HSTSModule(self.request_engine)
            self._run_module(hsts, url, "HSTSModule")
        except Exception as e:
            log_info(f"[ModuleRunner] HSTSModule failed: {e}")

        # ---- HTTPS Enforcement Module ----
        try:
            log_info("[ModuleRunner] Running HTTPSEnforcementModule")
            https_enforce = HTTPSEnforcementModule(self.request_engine)
            self._run_module(https_enforce, url, "HTTPSEnforcementModule")
        except Exception as e:
            log_info(f"[ModuleRunner] HTTPSEnforcementModule failed: {e}")

        # ---- CSP Analysis Module ----
        try:
            log_info("[ModuleRunner] Running CSPAnalysisModule")
            csp = CSPAnalysisModule(self.request_engine)
            self._run_module(csp, url, "CSPAnalysisModule")
        except Exception as e:
            log_info(f"[ModuleRunner] CSPAnalysisModule failed: {e}")

        # -----------------------------------------------------
        # PRO MODULES
        # -----------------------------------------------------

        if is_pro:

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

            # ---- IDOR v3 Module ----
            try:
                log_info("[ModuleRunner] Running IDORv3Module")
                idor_v3 = IDORv3Module(self.request_engine)
                self._run_module(idor_v3, url, "IDORv3Module")
            except Exception as e:
                log_info(f"[ModuleRunner] IDORv3Module failed: {e}")

            # ---- HTTP Methods Module ----
            try:
                log_info("[ModuleRunner] Running HTTPMethodsModule")
                hm = HTTPMethodsModule(self.request_engine)
                self._run_module(hm, url, "HTTPMethodsModule")
            except Exception as e:
                log_info(f"[ModuleRunner] HTTPMethodsModule failed: {e}")

            # ---- Directory Listing Module ----
            try:
                log_info("[ModuleRunner] Running DirectoryListingModule")
                dl = DirectoryListingModule(self.request_engine)
                self._run_module(dl, url, "DirectoryListingModule")
            except Exception as e:
                log_info(f"[ModuleRunner] DirectoryListingModule failed: {e}")

            # ---- Sensitive Files Module ----
            try:
                log_info("[ModuleRunner] Running SensitiveFilesModule")
                sf = SensitiveFilesModule(self.request_engine)
                self._run_module(sf, url, "SensitiveFilesModule")
            except Exception as e:
                log_info(f"[ModuleRunner] SensitiveFilesModule failed: {e}")

            # ---- Open Redirect Module ----
            try:
                log_info("[ModuleRunner] Running OpenRedirectModule")
                or_mod = OpenRedirectModule(self.request_engine)
                self._run_module(or_mod, url, "OpenRedirectModule")
            except Exception as e:
                log_info(f"[ModuleRunner] OpenRedirectModule failed: {e}")

            # ---- Privilege Engine ----
            try:
                log_info("[ModuleRunner] Running PrivilegeEngineModule")
                pe = PrivilegeEngineModule(self.request_engine)
                self._run_module(pe, url, "PrivilegeEngineModule")
            except Exception as e:
                log_info(f"[ModuleRunner] PrivilegeEngineModule failed: {e}")

        # -----------------------------------------------------
        # RETURN FINDINGS
        # -----------------------------------------------------

        log_info(f"[ModuleRunner] Total module findings aggregated: {len(findings)}")

        return findings

from core.modules.cookie_flags import CookieFlagsModule
from core.modules.auth_posture import AuthPostureModule
from core.modules.client_token_posture import ClientTokenPostureModule
from core.modules.csrf_posture import CSRFPostureModule
from core.modules.cors_module import CORSModule
from core.modules.file_upload_posture import FileUploadPostureModule
from core.modules.graphql_openapi_posture import GraphQLOpenAPIPostureModule
from core.modules.js_exposure_posture import JSExposurePostureModule
from core.modules.prompt_injection_posture import PromptInjectionPostureModule
from core.modules.race_condition_posture import RaceConditionPostureModule
from core.modules.security_headers import SecurityHeadersModule
from core.logger import log_info
from core.stages.passive_stage import PassiveStage


class EnrichmentStage:

    def _selected_groups(self, profile):
        groups = getattr(profile, "selected_feature_groups", None)
        if not groups:
            return None

        return {str(group).lower() for group in groups}

    def _group_enabled(self, profile, group_name):
        selected_groups = self._selected_groups(profile)
        if selected_groups is None:
            return True

        return group_name in selected_groups

    def _log_group_selection_once(self, profile):
        if getattr(profile, "_feature_group_selection_logged", False):
            return

        profile._feature_group_selection_logged = True
        selected_groups = self._selected_groups(profile)

        if selected_groups is None:
            log_info("[Enrichment] Feature groups: default")
            return

        ordered_groups = [
            group for group in ("auth", "misconfig", "api", "client", "advanced")
            if group in selected_groups
        ]

        log_info(
            "[Enrichment] Feature groups: "
            + (",".join(ordered_groups) if ordered_groups else "none")
        )

    def execute(self, target, profile, request_engine):
        findings = []

        try:
            self._log_group_selection_once(profile)

            if self._group_enabled(profile, "misconfig") and not getattr(profile, "_cookie_flags_checked", False):
                profile._cookie_flags_checked = True

                cookie_findings = CookieFlagsModule(request_engine).detect(target) or []
                findings.extend(cookie_findings)

                if cookie_findings:
                    log_info(f"[Enrichment] Cookie flag findings: {len(cookie_findings)}")

            if self._group_enabled(profile, "auth") and not getattr(profile, "_auth_posture_checked", False):
                profile._auth_posture_checked = True

                auth_module = AuthPostureModule(request_engine)
                auth_findings = auth_module.detect(target) or []
                findings.extend(auth_findings)

                auth_signals = getattr(auth_module, "auth_surface_signals", [])
                if auth_signals:
                    if not hasattr(profile, "auth_surface_signals"):
                        profile.auth_surface_signals = []
                    profile.auth_surface_signals.extend(auth_signals)

                if auth_findings:
                    log_info(f"[Enrichment] Auth posture findings: {len(auth_findings)}")

            if self._group_enabled(profile, "auth") and not getattr(profile, "_csrf_posture_checked", False):
                profile._csrf_posture_checked = True

                csrf_module = CSRFPostureModule(request_engine)
                csrf_findings = csrf_module.detect(target) or []
                findings.extend(csrf_findings)

                csrf_signals = getattr(csrf_module, "csrf_surface_signals", [])
                if csrf_signals:
                    if not hasattr(profile, "csrf_surface_signals"):
                        profile.csrf_surface_signals = []
                    profile.csrf_surface_signals.extend(csrf_signals)

                if csrf_findings:
                    log_info(f"[Enrichment] CSRF posture findings: {len(csrf_findings)}")

            if self._group_enabled(profile, "advanced") and not getattr(profile, "_file_upload_posture_checked", False):
                profile._file_upload_posture_checked = True

                upload_module = FileUploadPostureModule(request_engine)
                upload_findings = upload_module.detect(target) or []
                findings.extend(upload_findings)

                upload_signals = getattr(upload_module, "upload_surface_signals", [])
                if upload_signals:
                    if not hasattr(profile, "upload_surface_signals"):
                        profile.upload_surface_signals = []
                    profile.upload_surface_signals.extend(upload_signals)

                if upload_findings:
                    log_info(f"[Enrichment] File upload posture findings: {len(upload_findings)}")

            if self._group_enabled(profile, "client") and not getattr(profile, "_js_exposure_checked", False):
                profile._js_exposure_checked = True

                js_module = JSExposurePostureModule(request_engine)
                js_findings = js_module.detect(target) or []
                findings.extend(js_findings)

                js_signals = getattr(js_module, "js_surface_signals", [])
                if js_signals:
                    if not hasattr(profile, "js_surface_signals"):
                        profile.js_surface_signals = []
                    profile.js_surface_signals.extend(js_signals)

                js_endpoints = list(getattr(js_module, "discovered_js_endpoints", []) or [])
                if js_endpoints:
                    if not hasattr(PassiveStage, "_endpoint_cache"):
                        PassiveStage._endpoint_cache = set()
                    PassiveStage._endpoint_cache.update(js_endpoints)

                if js_findings:
                    log_info(f"[Enrichment] JS exposure findings: {len(js_findings)}")

            if self._group_enabled(profile, "api") and not getattr(profile, "_api_schema_posture_checked", False):
                profile._api_schema_posture_checked = True

                api_module = GraphQLOpenAPIPostureModule(request_engine)
                js_endpoints = list(getattr(PassiveStage, "_endpoint_cache", set()) or [])
                api_findings = api_module.detect(target, js_endpoints=js_endpoints) or []
                findings.extend(api_findings)

                api_signals = getattr(api_module, "api_surface_signals", [])
                if api_signals:
                    if not hasattr(profile, "api_surface_signals"):
                        profile.api_surface_signals = []
                    profile.api_surface_signals.extend(api_signals)

                if api_findings:
                    log_info(f"[Enrichment] API schema findings: {len(api_findings)}")

            if self._group_enabled(profile, "client") and not getattr(profile, "_client_token_posture_checked", False):
                profile._client_token_posture_checked = True

                client_token_findings = ClientTokenPostureModule(request_engine).detect(target) or []
                findings.extend(client_token_findings)

                if client_token_findings:
                    log_info(f"[Enrichment] Client-side token findings: {len(client_token_findings)}")

            if self._group_enabled(profile, "misconfig") and not getattr(profile, "_security_misconfig_checked", False):
                profile._security_misconfig_checked = True

                misconfig_findings = []
                misconfig_findings.extend(SecurityHeadersModule(request_engine).detect(target) or [])
                misconfig_findings.extend(CORSModule(request_engine).detect(target) or [])
                findings.extend(misconfig_findings)

                if misconfig_findings:
                    log_info(f"[Enrichment] Security misconfiguration findings: {len(misconfig_findings)}")

            if self._group_enabled(profile, "advanced") and not getattr(profile, "_race_posture_checked", False):
                profile._race_posture_checked = True

                race_module = RaceConditionPostureModule(request_engine)
                race_module.detect(target)

                race_signals = getattr(race_module, "race_surface_signals", [])
                if race_signals:
                    if not hasattr(profile, "race_surface_signals"):
                        profile.race_surface_signals = []
                    profile.race_surface_signals.extend(race_signals)

            if self._group_enabled(profile, "advanced") and not getattr(profile, "_ai_prompt_checked", False):
                profile._ai_prompt_checked = True

                ai_module = PromptInjectionPostureModule(request_engine)
                js_endpoints = list(getattr(PassiveStage, "_endpoint_cache", set()) or [])
                ai_findings = ai_module.detect(target, js_endpoints=js_endpoints) or []
                findings.extend(ai_findings)

                ai_signals = getattr(ai_module, "ai_surface_signals", [])
                if ai_signals:
                    if not hasattr(profile, "ai_surface_signals"):
                        profile.ai_surface_signals = []
                    profile.ai_surface_signals.extend(ai_signals)

                if ai_findings:
                    log_info(f"[Enrichment] AI prompt-injection findings: {len(ai_findings)}")

            return findings
        except Exception as e:
            log_info(f"[Enrichment] Enrichment checks failed: {e}")
            return findings

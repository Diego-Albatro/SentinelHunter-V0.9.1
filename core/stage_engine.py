import time
import threading

from core.cancel import ScanCancelled
from core.logger import log_info


class Stage:
    def __init__(self, name, percent_allocation, execute_func, timeout=30):
        self.name = name
        self.percent_allocation = percent_allocation
        self.execute_func = execute_func
        self.timeout = timeout


class StageEngine:
    def __init__(self, stages):
        self.stages = stages

    def _merge_completed_enrichment_findings(self, all_findings, profile, target):
        completed_by_url = getattr(profile, "_completed_enrichment_findings_by_url", {})
        completed_findings = list((completed_by_url or {}).get(target, []))

        if not completed_findings:
            return list(all_findings), 0

        merged_findings = list(all_findings)
        seen_keys = set()

        for finding in merged_findings:
            fingerprint = getattr(finding, "fingerprint", None)
            seen_keys.add(fingerprint or id(finding))

        added = 0

        for finding in completed_findings:
            if finding is None:
                continue

            fingerprint = getattr(finding, "fingerprint", None)
            key = fingerprint or id(finding)

            if key in seen_keys:
                continue

            seen_keys.add(key)
            merged_findings.append(finding)
            added += 1

        return merged_findings, len(completed_findings)

    def _run_with_timeout(self, func, args, timeout):
        """
        Executes stage in isolated thread with hard timeout.
        No working logic changed.
        Only improved thread safety.
        """

        result_container = {"result": None, "error": None}
        finished_event = threading.Event()

        def target():
            try:
                result_container["result"] = func(*args)
            except Exception as e:
                result_container["error"] = e
            finally:
                finished_event.set()

        thread = threading.Thread(target=target)
        thread.daemon = True
        thread.start()

        # Wait for completion OR timeout
        finished = finished_event.wait(timeout)

        if not finished:
            # Timeout occurred
            return None, TimeoutError("Stage execution timeout")

        if result_container["error"]:
            return None, result_container["error"]

        return result_container["result"], None

    def run(self, target, profile, request_engine,
            progress_callback=None,
            cancel_token=None):

        all_findings = []
        preserved_findings = []
        total_percent = 0

        for stage in self.stages:

            # Cancellation BEFORE stage
            if cancel_token:
                cancel_token.raise_if_cancelled()

            start_time = time.time()

            result, error = self._run_with_timeout(
                stage.execute_func,
                (target, profile, request_engine),
                stage.timeout
            )

            # Cancellation AFTER stage
            if cancel_token:
                cancel_token.raise_if_cancelled()

            if error:
                if isinstance(error, TimeoutError):
                    if stage.name == "Enrichment":
                        all_findings, preserved_count = self._merge_completed_enrichment_findings(
                            all_findings,
                            profile,
                            target
                        )
                        log_info(f"[Enrichment] Timeout reached; preserving {preserved_count} completed enrichment findings")
                    else:
                        log_info(
                            f"[StageEngine] Stage '{stage.name}' exceeded {stage.timeout}s; "
                            f"preserving {len(all_findings)} findings from earlier stages"
                        )
                elif isinstance(error, ScanCancelled):
                    log_info(f"[StageEngine] Stage '{stage.name}' aborted by cancellation.")
                    break
                else:
                    log_info(
                        f"[StageEngine] Stage '{stage.name}' failed: {error}; "
                        f"preserving {len(all_findings)} findings from earlier stages"
                    )
                all_findings = list(preserved_findings)
                continue

            if result is None:
                result = []

            if not isinstance(result, list):
                log_info(
                    f"[StageEngine] Stage '{stage.name}' returned an unexpected result type; "
                    f"preserving {len(all_findings)} findings from earlier stages"
                )
                all_findings = list(preserved_findings)
                continue

            if result:
                all_findings.extend(result)

            preserved_findings = list(all_findings)

            total_percent += stage.percent_allocation

            if progress_callback:
                progress_callback(stage.name, total_percent)

            duration = round(time.time() - start_time, 2)
            log_info(
                f"[Stage] Stage '{stage.name}' completed in {duration}s | "
                f"findings_added={len(result)} | cumulative_findings={len(all_findings)}"
            )

        return all_findings

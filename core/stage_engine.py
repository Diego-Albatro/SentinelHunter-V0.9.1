import time
import threading

from core.cancel import ScanCancelled


class Stage:
    def __init__(self, name, percent_allocation, execute_func, timeout=30):
        self.name = name
        self.percent_allocation = percent_allocation
        self.execute_func = execute_func
        self.timeout = timeout


class StageEngine:
    def __init__(self, stages):
        self.stages = stages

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
                    print(f"[Timeout] Stage '{stage.name}' exceeded {stage.timeout}s")
                elif isinstance(error, ScanCancelled):
                    print(f"[Cancelled] Stage '{stage.name}' aborted.")
                    break
                else:
                    print(f"Stage '{stage.name}' failed:", error)
                continue

            if result:
                if not isinstance(result, list):
                    raise TypeError(
                        f"Stage '{stage.name}' must return List[Finding]"
                    )
                all_findings.extend(result)

            total_percent += stage.percent_allocation

            if progress_callback:
                progress_callback(stage.name, total_percent)

            duration = round(time.time() - start_time, 2)
            print(f"Stage '{stage.name}' completed in {duration}s")

        return all_findings
import time
import threading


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
        result_container = {"result": None, "error": None}

        def target():
            try:
                result_container["result"] = func(*args)
            except Exception as e:
                result_container["error"] = e

        thread = threading.Thread(target=target)
        thread.daemon = True
        thread.start()
        thread.join(timeout)

        if thread.is_alive():
            return None, TimeoutError("Stage execution timeout")

        if result_container["error"]:
            return None, result_container["error"]

        return result_container["result"], None

    def run(self, target, profile, request_engine, progress_callback=None):
        all_findings = []
        total_percent = 0

        for stage in self.stages:
            start_time = time.time()

            result, error = self._run_with_timeout(
                stage.execute_func,
                (target, profile, request_engine),
                stage.timeout
            )

            if error:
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
import math

from app.core.process_monitor import list_processes


class CPUDetector:
    """Detect high CPU usage as a supporting threat indicator."""

    def __init__(
        self, threshold=85.0, *, max_identities=10000
    ):
        if (
            type(max_identities) is not int
            or not 1 <= max_identities <= 1000000
        ):
            raise ValueError("Invalid CPU identity capacity")

        self.max_identities = max_identities
        threshold = float(threshold)

        if not math.isfinite(threshold) or threshold <= 0:
            raise ValueError("Invalid CPU threshold")

        self.threshold = threshold
        self.active_alerts = set()

    def analyze(self, process):
        """Analyze one process without modifying it."""

        try:
            cpu_percent = float(process["cpu_percent"])

            if not math.isfinite(cpu_percent):
                return None

            if cpu_percent < 0:
                return None

            return {
                "type": "cpu_spike",
                "pid": process["pid"],
                "create_time": process.get("create_time"),
                "process_name": process.get(
                    "name", "unknown"
                ),
                "executable": process.get("executable"),
                "cpu_percent": round(cpu_percent, 2),
                "memory_percent": process.get(
                    "memory_percent"
                ),
                "threshold": self.threshold,
                "detected": cpu_percent >= self.threshold,
                "simulation_mode": True,
            }

        except (KeyError, TypeError, ValueError, OverflowError):
            return None

    def scan(self, processes=None):
        """Return alerts for all processes meeting the threshold."""

        alerts = []

        if processes is None:
            processes = list_processes()

        for process in processes:
            result = self.analyze(process)

            if result is not None and result["detected"]:
                alerts.append(result)

        return alerts

    def scan_new_alerts(self, processes=None):
        """Return new CPU alerts and suppress repeated alerts."""

        alerts = []
        current_alerts = set()

        results = (
            self.scan()
            if processes is None
            else self.scan(processes)
        )

        for result in results:
            pid = result["pid"]
            create_time = result["create_time"]

            # Do not suppress alerts without reliable identity.
            if (
                not isinstance(pid, int)
                or isinstance(pid, bool)
                or pid <= 0
                or not isinstance(create_time, (int, float))
                or isinstance(create_time, bool)
                or not math.isfinite(create_time)
                or create_time <= 0
            ):
                alerts.append(result)
                continue

            identity = (pid, create_time)

            if (
                identity not in self.active_alerts
                and identity not in current_alerts
            ):
                alerts.append(result)

            if len(current_alerts) < self.max_identities:
                current_alerts.add(identity)

        self.active_alerts = current_alerts

        return alerts

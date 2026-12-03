"""Bounded, read-only process disk-write rate tracking."""

import math
from time import monotonic


class ProcessWriteTracker:
    """Calculate write rates using consecutive process observations."""

    def __init__(self, max_processes=10000, max_sample_gap=60):
        if (
            type(max_processes) is not int
            or not 1 <= max_processes <= 1000000
        ):
            raise ValueError("Invalid process tracking capacity")

        if (
            type(max_sample_gap) is not int
            or not 1 <= max_sample_gap <= 3600
        ):
            raise ValueError("Invalid maximum sample gap")

        self.max_processes = max_processes
        self.max_sample_gap = max_sample_gap
        self.previous = {}
        self.last_timestamp = None

    @staticmethod
    def _identity(process):
        pid = process.get("pid")
        created = process.get("create_time")

        if type(pid) is not int or not 1 <= pid <= 2**63 - 1:
            return None

        if type(created) not in (int, float):
            return None

        try:
            created = float(created)
        except OverflowError:
            return None

        if not math.isfinite(created) or created <= 0:
            return None

        return pid, created

    def observe(self, processes, *, timestamp=None):
        """Return valid write-rate measurements from one snapshot."""

        now = monotonic() if timestamp is None else timestamp

        if type(now) not in (int, float):
            raise ValueError("Invalid observation timestamp")

        try:
            now = float(now)
        except OverflowError as error:
            raise ValueError("Invalid observation timestamp") from error

        if not math.isfinite(now) or now < 0:
            raise ValueError("Invalid observation timestamp")

        if self.last_timestamp is not None and now <= self.last_timestamp:
            raise ValueError("Observation timestamp must increase")

        current = {}
        rates = []
        seen = set()
        duplicates = set()

        for process in processes:
            if not isinstance(process, dict):
                continue

            identity = self._identity(process)

            if identity is None:
                continue

            if identity in seen:
                duplicates.add(identity)
                current.pop(identity, None)
                continue

            if len(seen) >= self.max_processes:
                # Reject an oversized snapshot without changing state.
                raise ValueError("Process snapshot exceeds tracking capacity")

            seen.add(identity)

            counter = process.get("write_bytes")

            if (
                type(counter) is not int
                or not 0 <= counter <= 2**63 - 1
            ):
                continue

            current[identity] = (counter, now, process)

        for identity, (counter, observed, process) in current.items():
            if identity in duplicates:
                continue

            previous = self.previous.get(identity)

            if previous is None:
                continue

            old_counter, old_timestamp = previous
            elapsed = observed - old_timestamp

            if elapsed <= 0 or elapsed > self.max_sample_gap:
                continue

            if counter < old_counter:
                continue

            delta = counter - old_counter
            rate = delta / elapsed

            if not math.isfinite(rate):
                continue

            rates.append({
                "pid": identity[0],
                "create_time": identity[1],
                "process_name": process.get("name", "unknown"),
                "executable": process.get("executable"),
                "write_bytes": counter,
                "write_delta_bytes": delta,
                "elapsed_seconds": elapsed,
                "write_bytes_per_second": rate,
                "simulation_mode": True,
            })

        self.previous = {
            identity: (counter, observed)
            for identity, (counter, observed, _) in current.items()
            if identity not in duplicates
        }

        self.last_timestamp = now

        return rates

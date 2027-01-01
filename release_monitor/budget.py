"""Cross-process reservations committed before a limited operation starts."""
import json
from pathlib import Path
import sys
import time
from .domain import MAX_SANE_PAUSE


def validate_limits(values):
    keys = {"rest_per_hour", "verify_per_hour", "requests_per_refresh", "warning_percent"}
    if not isinstance(values, dict) or set(values) != keys:
        raise ValueError("Invalid budget settings")
    if any(type(n) is not int or n <= 0 for n in values.values()):
        raise ValueError("Expected positive integer budgets")
    if values["requests_per_refresh"] > 40 or values["warning_percent"] > 100:
        raise ValueError("Budget settings exceed supported bounds")
    return values


LIMITS = validate_limits(json.loads(Path(__file__).with_name("limits.json").read_text(encoding="utf-8")))


class BudgetLimit(Exception):
    def __init__(self, message, retry_at):
        self.retry_at = retry_at
        super().__init__(message)


def reserve(store, service, next_start=None):
    cap = LIMITS[service + "_per_hour"]
    warning = LIMITS["warning_percent"]
    with store.db() as connection:
        connection.execute("BEGIN IMMEDIATE")
        state = dict(connection.execute("SELECT name,value FROM monitor_state"))
        timestamp = time.time()
        if state.get("pause_invalid", 0) or state.get("pause", 0) > timestamp + MAX_SANE_PAUSE:
            raise BudgetLimit("Invalid or excessive GitHub quota pause; verify GitHub rate limit and run recover-pause", max(state.get("pause", 0), int(timestamp) + 60))
        if state.get("pause", 0) > timestamp:
            raise BudgetLimit("GitHub quota pause", state["pause"])
        hour = int(timestamp // 3600)
        period = service + "_hour"
        used = state.get(service, 0) if state.get(period) == hour else 0
        if state.get(period, 0) > hour or used >= cap:
            raise BudgetLimit("Hourly GitHub budget exhausted", (max(hour, state[period])+1)*3600)
        updates = [(period, hour), (service, used+1)]
        if next_start is not None:
            updates.append(("next_start", next_start))
        connection.executemany("INSERT OR REPLACE INTO monitor_state VALUES (?,?)", updates)
    if used * 100 < cap * warning <= (used+1) * 100:
        print(f"GitHub {service} reached {warning}% of its hourly budget", file=sys.stderr)

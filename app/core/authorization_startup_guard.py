"""Read-only authorization startup safety assessment."""

from sqlalchemy import text
from sqlalchemy.engine import Engine


class AuthorizationStartupError(RuntimeError):
    """Authorization startup safety cannot be established."""


class AuthorizationStartupGuard:
    """Inspect unresolved claims without executing or recovering them."""

    UNRESOLVED = frozenset({
        "claimed",
        "executing",
        "recovery_required",
    })

    TERMINAL = frozenset({
        "completed",
        "failed",
    })

    def __init__(self, engine):
        if not isinstance(engine, Engine):
            raise AuthorizationStartupError(
                "Valid database engine required"
            )

        if engine.dialect.name != "sqlite":
            raise AuthorizationStartupError(
                "SQLite database required"
            )

        self._engine = engine

    def assess(self):
        """Return a read-only authorization safety assessment."""

        counts = {
            "claimed": 0,
            "executing": 0,
            "recovery_required": 0,
            "completed": 0,
            "failed": 0,
        }

        try:
            with self._engine.connect() as connection:
                rows = connection.execute(
                    text(
                        "SELECT status, simulation_mode, COUNT(*) "
                        "FROM response_authorizations "
                        "GROUP BY status, simulation_mode"
                    )
                ).fetchall()

            for status, simulation_mode, count in rows:
                if (
                    type(status) is not str
                    or status not in counts
                    or type(simulation_mode) is not int
                    or simulation_mode != 1
                    or type(count) is not int
                    or count < 1
                ):
                    raise AuthorizationStartupError(
                        "Invalid persisted authorization state"
                    )

                counts[status] += count

        except AuthorizationStartupError:
            raise

        except Exception as error:
            raise AuthorizationStartupError(
                "Authorization safety assessment failed"
            ) from error

        unresolved = sum(
            counts[status]
            for status in self.UNRESOLVED
        )

        return {
            "safe_to_initialize": unresolved == 0,
            "unresolved_count": unresolved,
            "status_counts": counts,
            "simulation_mode": True,
        }

    def require_clear(self):
        """Reject startup when unresolved authorizations exist."""

        assessment = self.assess()

        if assessment["safe_to_initialize"] is not True:
            raise AuthorizationStartupError(
                "Unresolved authorizations require review"
            )

        return assessment

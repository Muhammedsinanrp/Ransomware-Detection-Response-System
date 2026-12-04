"""Persistent simulation-only execution safety marker."""

import os
import stat
from pathlib import Path
from contextlib import contextmanager

from app.core.response_manager import ResponseManager
from app.core.persistent_execution_identity import (
    PersistentExecutionIdentity,
    PersistentIdentityError,
)


class ExecutionSafetyError(RuntimeError):
    """Reject unsafe or unresolved evidence execution."""


class ExecutionSafety:
    MARKER = ".response-execution.pending"

    def __init__(self, config):
        if config.app.simulation_mode is not True:
            raise ExecutionSafetyError(
                "Simulation mode required"
            )

        self._config = config
        self._root = Path.cwd().resolve()
        self._manager = ResponseManager(config)

        self._directory_paths = (
            self._root,
            self._root / "data",
            self._root / "data/sandbox",
            self._root / "data/quarantine",
        )

        self._directory_identities = (
            self._capture_directory_identities()
        )

    @staticmethod
    def _identity(fd):
        info = os.fstat(fd)

        if (
            not stat.S_ISDIR(info.st_mode)
            or info.st_uid != os.geteuid()
        ):
            raise ExecutionSafetyError(
                "Invalid execution directory identity"
            )

        return info.st_dev, info.st_ino

    def _capture_directory_identities(self):
        identities = []

        try:
            for path in self._directory_paths:
                with self._manager._open_directory(path) as fd:
                    identities.append(self._identity(fd))

        except OSError as error:
            raise ExecutionSafetyError(
                "Execution directory access failed"
            ) from error

        return tuple(identities)

    def _validate_directory_identities(self):
        if (
            self._capture_directory_identities()
            != self._directory_identities
        ):
            raise ExecutionSafetyError(
                "Execution directory identity changed"
            )

    def _validate_persistent_identity(self):
        try:
            PersistentExecutionIdentity.validate(
                self._root,
                self._directory_identities,
            )
        except PersistentIdentityError as error:
            raise ExecutionSafetyError(
                "Persistent execution identity rejected"
            ) from error

    @contextmanager
    def _directory(self):
        if (
            self._config.app.simulation_mode is not True
            or Path.cwd().resolve() != self._root
            or self._config.storage.database != "data/rdrs.db"
            or self._config.storage.quarantine != "data/quarantine"
            or self._config.monitoring.directories != ["data/sandbox"]
        ):
            raise ExecutionSafetyError(
                "Execution configuration changed"
            )

        self._validate_directory_identities()
        self._validate_persistent_identity()

        with self._manager._open_directory(
            self._root / "data"
        ) as fd:
            if self._identity(fd) != self._directory_identities[1]:
                raise ExecutionSafetyError(
                    "Execution state directory identity changed"
                )

            info = os.fstat(fd)

            if (
                not stat.S_ISDIR(info.st_mode)
                or info.st_uid != os.geteuid()
                or stat.S_IMODE(info.st_mode) & 0o022
            ):
                raise ExecutionSafetyError(
                    "Unsafe execution state directory"
                )

            yield fd

            self._validate_directory_identities()
            self._validate_persistent_identity()

    def require_clear(self):
        """Reject every existing marker, including malformed ones."""

        with self._directory() as directory_fd:
            try:
                os.stat(
                    self.MARKER,
                    dir_fd=directory_fd,
                    follow_symlinks=False,
                )
            except FileNotFoundError:
                return True

            raise ExecutionSafetyError(
                "Unresolved execution requires review"
            )

    def reserve(self):
        """Create an exclusive durable marker before execution."""

        with self._directory() as directory_fd:
            try:
                fd = os.open(
                    self.MARKER,
                    os.O_WRONLY
                    | os.O_CREAT
                    | os.O_EXCL
                    | os.O_NOFOLLOW
                    | os.O_CLOEXEC,
                    0o600,
                    dir_fd=directory_fd,
                )
            except FileExistsError as error:
                raise ExecutionSafetyError(
                    "Unresolved execution requires review"
                ) from error

            try:
                os.fchmod(fd, 0o600)

                payload = b"SIMULATION_EXECUTION_PENDING\\n"

                if os.write(fd, payload) != len(payload):
                    raise ExecutionSafetyError(
                        "Incomplete execution marker"
                    )

                os.fsync(fd)
                os.fsync(directory_fd)

            finally:
                os.close(fd)

        return True

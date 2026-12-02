"""Secure simulation-only evidence metadata storage."""

import os
import stat
import fcntl

from pathlib import Path
from contextlib import contextmanager
from uuid import UUID, uuid4

from app.core.evidence_metadata import EvidenceMetadata
from app.core.response_manager import ResponseSecurityError


class EvidenceMetadataStore:
    """Store one immutable JSON record per collection event."""

    MAX_RECORD_BYTES = 32768

    DIRECTORY_FLAGS = (
        os.O_RDONLY
        | os.O_DIRECTORY
        | os.O_NOFOLLOW
        | os.O_CLOEXEC
    )

    FILE_FLAGS = (
        os.O_RDONLY
        | os.O_NOFOLLOW
        | os.O_CLOEXEC
        | os.O_NONBLOCK
    )

    def __init__(self, config):
        if config.app.simulation_mode is not True:
            raise ResponseSecurityError(
                "Simulation mode required"
            )

        self.root = Path.cwd().resolve()
        self.directory = (
            self.root / "data" / "evidence_metadata"
        )

    @staticmethod
    def _validate_directory(fd):
        info = os.fstat(fd)

        if (
            not stat.S_ISDIR(info.st_mode)
            or info.st_uid != os.geteuid()
            or stat.S_IMODE(info.st_mode) != 0o700
        ):
            raise ResponseSecurityError(
                "Private metadata directory required"
            )

    @staticmethod
    def _validate_file(info):
        if (
            not stat.S_ISREG(info.st_mode)
            or info.st_uid != os.geteuid()
            or info.st_nlink != 1
            or stat.S_IMODE(info.st_mode) != 0o600
        ):
            raise ResponseSecurityError(
                "Unsafe metadata file"
            )

    @contextmanager
    def _open_directory(self):
        fd = os.open("/", self.DIRECTORY_FLAGS)

        try:
            for part in self.directory.parts[1:]:
                next_fd = os.open(
                    part,
                    self.DIRECTORY_FLAGS,
                    dir_fd=fd,
                )
                os.close(fd)
                fd = next_fd

            self._validate_directory(fd)
            yield fd

        finally:
            os.close(fd)

    @staticmethod
    def _filename(evidence_id):
        if (
            not isinstance(evidence_id, UUID)
            or evidence_id.version != 4
        ):
            raise ResponseSecurityError(
                "Invalid metadata UUID"
            )

        return f"{evidence_id.hex}.json"

    @staticmethod
    def _write_all(fd, payload):
        remaining = memoryview(payload)

        while remaining:
            written = os.write(fd, remaining)

            if written <= 0:
                raise OSError(
                    "Incomplete metadata write"
                )

            remaining = remaining[written:]

    def save(self, record):
        if not isinstance(record, EvidenceMetadata):
            raise ResponseSecurityError(
                "Validated metadata required"
            )

        payload = record.model_dump_json().encode("utf-8")

        record = EvidenceMetadata.model_validate_json(
            payload
        )

        if len(payload) > self.MAX_RECORD_BYTES:
            raise ResponseSecurityError(
                "Metadata record too large"
            )

        name = self._filename(record.evidence_id)
        temporary = f".{uuid4().hex}.tmp"

        with self._open_directory() as directory_fd:
            fcntl.flock(directory_fd, fcntl.LOCK_EX)

            try:
                fd = os.open(
                    temporary,
                    os.O_WRONLY
                    | os.O_CREAT
                    | os.O_EXCL
                    | os.O_NOFOLLOW
                    | os.O_CLOEXEC,
                    0o600,
                    dir_fd=directory_fd,
                )

                published = False
                staging = True

                try:
                    os.fchmod(fd, 0o600)
                    self._validate_file(os.fstat(fd))

                    self._write_all(fd, payload)
                    os.fsync(fd)

                    self._validate_directory(directory_fd)

                    os.link(
                        temporary,
                        name,
                        src_dir_fd=directory_fd,
                        dst_dir_fd=directory_fd,
                        follow_symlinks=False,
                    )

                    published = True

                    os.unlink(
                        temporary,
                        dir_fd=directory_fd,
                    )

                    staging = False
                    os.fsync(directory_fd)

                    return name

                except BaseException:
                    if published:
                        os.unlink(
                            name,
                            dir_fd=directory_fd,
                        )
                        os.fsync(directory_fd)
                    raise

                finally:
                    try:
                        if staging:
                            os.unlink(
                                temporary,
                                dir_fd=directory_fd,
                            )
                    finally:
                        os.close(fd)

            finally:
                fcntl.flock(directory_fd, fcntl.LOCK_UN)

    def load(self, evidence_id):
        name = self._filename(evidence_id)

        with self._open_directory() as directory_fd:
            fcntl.flock(directory_fd, fcntl.LOCK_SH)

            try:
                fd = os.open(
                    name,
                    self.FILE_FLAGS,
                    dir_fd=directory_fd,
                )

                try:
                    before = os.fstat(fd)
                    self._validate_file(before)

                    if not (
                        0 < before.st_size
                        <= self.MAX_RECORD_BYTES
                    ):
                        raise ResponseSecurityError(
                            "Invalid metadata size"
                        )

                    payload = bytearray()

                    while True:
                        chunk = os.read(fd, 4096)

                        if not chunk:
                            break

                        payload.extend(chunk)

                        if len(payload) > self.MAX_RECORD_BYTES:
                            raise ResponseSecurityError(
                                "Metadata record too large"
                            )

                    after = os.fstat(fd)

                    self._validate_file(after)

                    if (
                        len(payload) != before.st_size
                        or before.st_size != after.st_size
                        or before.st_mtime_ns != after.st_mtime_ns
                        or before.st_ctime_ns != after.st_ctime_ns
                    ):
                        raise ResponseSecurityError(
                            "Metadata changed during read"
                        )

                    record = (
                        EvidenceMetadata.model_validate_json(
                            bytes(payload)
                        )
                    )

                    if record.evidence_id != evidence_id:
                        raise ResponseSecurityError(
                            "Metadata identity mismatch"
                        )

                    return record

                finally:
                    os.close(fd)

            finally:
                fcntl.flock(directory_fd, fcntl.LOCK_UN)

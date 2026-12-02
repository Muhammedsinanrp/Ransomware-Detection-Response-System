"""Simulation-only evidence preservation for RDRS."""

import os
import stat

from pathlib import Path
from contextlib import contextmanager


class ResponseSecurityError(ValueError):
    """Unsafe response operation rejected."""


class ResponseManager:
    """Validate sandbox evidence without modifying original files."""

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
        self.sandbox = self.root / "data/sandbox"
        self.quarantine = self.root / "data/quarantine"

        configured = Path(config.storage.quarantine)

        if not configured.is_absolute():
            configured = self.root / configured

        if configured != self.quarantine:
            raise ResponseSecurityError(
                "Invalid quarantine directory"
            )

        for directory in (self.sandbox, self.quarantine):
            with self._open_directory(directory):
                pass

    @contextmanager
    def _open_directory(self, directory):
        """Open every directory component without following symlinks."""

        directory = Path(directory)

        if not directory.is_absolute():
            raise ResponseSecurityError(
                "Absolute directory required"
            )

        if ".." in directory.parts:
            raise ResponseSecurityError(
                "Directory traversal rejected"
            )

        fd = os.open("/", self.DIRECTORY_FLAGS)

        try:
            for component in directory.parts[1:]:
                next_fd = os.open(
                    component,
                    self.DIRECTORY_FLAGS,
                    dir_fd=fd,
                )

                os.close(fd)
                fd = next_fd

            yield fd

        finally:
            os.close(fd)

    def _relative_source(self, file_path):
        """Validate lexical sandbox boundaries."""

        if not isinstance(file_path, (str, Path)):
            raise ResponseSecurityError(
                "Invalid source path type"
            )

        if not str(file_path).strip():
            raise ResponseSecurityError(
                "Empty source path"
            )

        if chr(0) in str(file_path):
            raise ResponseSecurityError(
                "Invalid source path"
            )

        path = Path(file_path)

        if ".." in path.parts:
            raise ResponseSecurityError(
                "Path traversal rejected"
            )

        if not path.is_absolute():
            path = self.root / path

        if not path.is_relative_to(self.sandbox):
            raise ResponseSecurityError(
                "Source outside sandbox"
            )

        relative = path.relative_to(self.sandbox)

        if not relative.parts:
            raise ResponseSecurityError(
                "Sandbox root is not a source file"
            )

        return relative

    @staticmethod
    def _validate_file_stat(info):
        """Accept only regular files with a single hardlink."""

        if not stat.S_ISREG(info.st_mode):
            raise ResponseSecurityError(
                "Source must be a regular file"
            )

        if info.st_nlink != 1:
            raise ResponseSecurityError(
                "Hardlinked source rejected"
            )

    @contextmanager
    def _open_source(self, file_path):
        """Open a sandbox file using directory-relative descriptors."""

        relative = self._relative_source(file_path)
        parent = self.sandbox / relative.parent

        with self._open_directory(parent) as directory_fd:
            name = relative.name

            before = os.stat(
                name,
                dir_fd=directory_fd,
                follow_symlinks=False,
            )

            self._validate_file_stat(before)

            fd = os.open(
                name,
                self.FILE_FLAGS,
                dir_fd=directory_fd,
            )

            try:
                after = os.fstat(fd)

                self._validate_file_stat(after)

                if (
                    before.st_dev,
                    before.st_ino,
                ) != (
                    after.st_dev,
                    after.st_ino,
                ):
                    raise ResponseSecurityError(
                        "Source identity changed"
                    )

                yield fd, after

            finally:
                os.close(fd)

    def validate_source(
        self, file_path, *, include_signature=False
    ):
        """Return metadata for a validated source file."""

        if type(include_signature) is not bool:
            raise ResponseSecurityError(
                "Invalid source signature option"
            )

        with self._open_source(file_path) as (_, info):
            result = {
                "relative_path": str(
                    self._relative_source(file_path)
                ),
                "size_bytes": info.st_size,
                "device": info.st_dev,
                "inode": info.st_ino,
                "simulation_mode": True,
            }

            if include_signature:
                result["source_signature"] = (
                    self._source_signature(info)
                )

            return result


    MAX_FILE_BYTES = 25 * 1024**2
    MAX_STORAGE_BYTES = 500 * 1024**2
    MIN_FREE_BYTES = 1024**3
    COPY_CHUNK_BYTES = 65536
    MAX_STORAGE_ENTRIES = 10000

    @staticmethod
    def _require_private_directory(fd):
        """Require a private directory owned by the current user."""

        info = os.fstat(fd)

        if (
            not stat.S_ISDIR(info.st_mode)
            or info.st_uid != os.geteuid()
            or stat.S_IMODE(info.st_mode) != 0o700
        ):
            raise ResponseSecurityError(
                "Private quarantine directory required"
            )

    def _check_storage_capacity(self, fd, incoming):
        """Check logical storage usage and available disk space."""

        if incoming < 0 or incoming > self.MAX_FILE_BYTES:
            raise ResponseSecurityError(
                "Source exceeds file size limit"
            )

        total = 0
        count = 0

        with os.scandir(fd) as entries:
            for entry in entries:
                count += 1

                if count >= self.MAX_STORAGE_ENTRIES:
                    raise ResponseSecurityError(
                        "Quarantine entry limit exceeded"
                    )

                info = entry.stat(follow_symlinks=False)

                if (
                    not stat.S_ISREG(info.st_mode)
                    or info.st_nlink != 1
                    or info.st_uid != os.geteuid()
                    or stat.S_IMODE(info.st_mode) != 0o600
                ):
                    raise ResponseSecurityError(
                        "Unexpected quarantine entry"
                    )

                total += info.st_size

                if total + incoming > self.MAX_STORAGE_BYTES:
                    raise ResponseSecurityError(
                        "Quarantine storage limit exceeded"
                    )

        if total + incoming > self.MAX_STORAGE_BYTES:
            raise ResponseSecurityError(
                "Quarantine storage limit exceeded"
            )

        usage = os.fstatvfs(fd)

        available = usage.f_bavail * usage.f_frsize

        if available < self.MIN_FREE_BYTES + incoming:
            raise ResponseSecurityError(
                "Insufficient free disk space"
            )

    @staticmethod
    def _source_signature(info):
        """Return metadata used to detect source changes."""

        return (
            info.st_dev,
            info.st_ino,
            info.st_mode,
            info.st_nlink,
            info.st_size,
            info.st_mtime_ns,
            info.st_ctime_ns,
        )

    @staticmethod
    def _write_all(fd, content):
        """Handle partial writes safely."""

        remaining = memoryview(content)

        while remaining:
            written = os.write(fd, remaining)

            if written <= 0:
                raise OSError("Incomplete evidence write")

            remaining = remaining[written:]

    def _copy_and_verify(self, source_fd, destination_fd, before):
        """Copy bounded evidence and verify destination integrity."""

        from hashlib import sha256

        source_digest = sha256()
        copied = 0

        while True:
            chunk = os.read(
                source_fd,
                self.COPY_CHUNK_BYTES,
            )

            if not chunk:
                break

            copied += len(chunk)

            if (
                copied > self.MAX_FILE_BYTES
                or copied > before.st_size
            ):
                raise ResponseSecurityError(
                    "Source grew during evidence copy"
                )

            source_digest.update(chunk)

            self._write_all(destination_fd, chunk)

        if copied != before.st_size:
            raise ResponseSecurityError(
                "Source size changed during evidence copy"
            )

        after = os.fstat(source_fd)

        if (
            self._source_signature(before)
            != self._source_signature(after)
        ):
            raise ResponseSecurityError(
                "Source changed during evidence copy"
            )

        os.fsync(destination_fd)
        os.lseek(destination_fd, 0, os.SEEK_SET)

        destination_digest = sha256()
        verified_bytes = 0

        while True:
            chunk = os.read(
                destination_fd,
                self.COPY_CHUNK_BYTES,
            )

            if not chunk:
                break

            verified_bytes += len(chunk)

            if verified_bytes > copied:
                raise ResponseSecurityError(
                    "Evidence size verification failed"
                )

            destination_digest.update(chunk)

        if (
            verified_bytes != copied
            or source_digest.digest()
            != destination_digest.digest()
        ):
            raise ResponseSecurityError(
                "Evidence integrity verification failed"
            )

        if (
            self._source_signature(before)
            != self._source_signature(os.fstat(source_fd))
        ):
            raise ResponseSecurityError(
                "Source changed during evidence verification"
            )

        return copied, source_digest.hexdigest()

    def preserve_evidence(
        self, file_path, *,
        deduplicate=False,
        expected_signature=None,
    ):
        """Preserve a verified copy without modifying the source."""

        import fcntl
        from uuid import uuid4

        if type(deduplicate) is not bool:
            raise ResponseSecurityError(
                "Invalid deduplication option"
            )

        if expected_signature is not None:
            if (
                type(expected_signature) is not tuple
                or len(expected_signature) != 7
                or any(
                    type(value) is not int
                    for value in expected_signature
                )
            ):
                raise ResponseSecurityError(
                    "Invalid expected source signature"
                )

            device, inode, mode, links, size, _, _ = (
                expected_signature
            )

            if (
                device < 0
                or inode <= 0
                or mode < 0
                or not stat.S_ISREG(mode)
                or links != 1
                or not 0 <= size <= self.MAX_FILE_BYTES
            ):
                raise ResponseSecurityError(
                    "Invalid expected source signature"
                )

        relative = self._relative_source(file_path)

        with self._open_directory(self.quarantine) as directory_fd:

            self._require_private_directory(directory_fd)

            fcntl.flock(directory_fd, fcntl.LOCK_EX)

            try:
                with self._open_source(file_path) as (
                    source_fd, before
                ):
                    if (
                        expected_signature is not None
                        and self._source_signature(before)
                        != expected_signature
                    ):
                        raise ResponseSecurityError(
                            "Expected source signature mismatch"
                        )

                    expected_digest = None

                    if deduplicate:
                        expected_digest = (
                            self._digest_source_for_dedup(
                                source_fd, before
                            )
                        )

                        candidate = f"{expected_digest}.bin"

                        try:
                            os.stat(
                                candidate,
                                dir_fd=directory_fd,
                                follow_symlinks=False,
                            )
                        except FileNotFoundError:
                            pass
                        else:
                            self._check_storage_capacity(
                                directory_fd, 0
                            )

                            self._verify_existing_evidence(
                                directory_fd,
                                candidate,
                                before.st_size,
                                expected_digest,
                            )

                            if (
                                self._source_signature(before)
                                != self._source_signature(
                                    os.fstat(source_fd)
                                )
                            ):
                                raise ResponseSecurityError(
                                    "Source changed during evidence reuse"
                                )

                            return {
                                "action": "evidence_reused",
                                "source_relative_path": str(relative),
                                "evidence_name": candidate,
                                "size_bytes": before.st_size,
                                "sha256": expected_digest,
                                "deduplicated": True,
                                "simulation_mode": True,
                            }

                    self._check_storage_capacity(
                        directory_fd,
                        before.st_size,
                    )

                    token = uuid4().hex

                    temporary_name = f".{token}.tmp"
                    evidence_name = (
                        f"{expected_digest}.bin"
                        if deduplicate
                        else f"{token}.bin"
                    )

                    destination_fd = os.open(
                        temporary_name,
                        os.O_RDWR
                        | os.O_CREAT
                        | os.O_EXCL
                        | os.O_NOFOLLOW
                        | os.O_CLOEXEC,
                        0o600,
                        dir_fd=directory_fd,
                    )

                    published = False
                    staging_exists = True

                    try:
                        os.fchmod(destination_fd, 0o600)

                        copied, digest = self._copy_and_verify(
                            source_fd,
                            destination_fd,
                            before,
                        )

                        if (
                            deduplicate
                            and digest != expected_digest
                        ):
                            raise ResponseSecurityError(
                                "Source digest changed before publication"
                            )

                        self._require_private_directory(
                            directory_fd
                        )

                        os.link(
                            temporary_name,
                            evidence_name,
                            src_dir_fd=directory_fd,
                            dst_dir_fd=directory_fd,
                            follow_symlinks=False,
                        )

                        published = True

                        os.unlink(
                            temporary_name,
                            dir_fd=directory_fd,
                        )

                        staging_exists = False

                        os.fsync(directory_fd)

                        return {
                            "action": "evidence_preserved",
                            "source_relative_path": str(relative),
                            "evidence_name": evidence_name,
                            "size_bytes": copied,
                            "sha256": digest,
                            **(
                                {"deduplicated": False}
                                if deduplicate else {}
                            ),
                            "simulation_mode": True,
                        }

                    except BaseException:
                        if published:
                            os.unlink(
                                evidence_name,
                                dir_fd=directory_fd,
                            )

                        raise

                    finally:
                        try:
                            if staging_exists:
                                os.unlink(
                                    temporary_name,
                                    dir_fd=directory_fd,
                                )
                        finally:
                            os.close(destination_fd)

            finally:
                fcntl.flock(directory_fd, fcntl.LOCK_UN)


    def _verify_existing_evidence(
        self, directory_fd, evidence_name,
        expected_size, expected_digest
    ):
        """Verify existing evidence before duplicate reuse."""

        from hashlib import sha256

        if (
            type(expected_size) is not int
            or not 0 <= expected_size <= self.MAX_FILE_BYTES
            or not isinstance(expected_digest, str)
            or len(expected_digest) != 64
            or any(
                char not in "0123456789abcdef"
                for char in expected_digest
            )
            or evidence_name != f"{expected_digest}.bin"
        ):
            raise ResponseSecurityError(
                "Invalid evidence identity"
            )

        self._require_private_directory(directory_fd)

        fd = os.open(
            evidence_name,
            os.O_RDONLY
            | os.O_NOFOLLOW
            | os.O_CLOEXEC
            | os.O_NONBLOCK,
            dir_fd=directory_fd,
        )

        try:
            before = os.fstat(fd)

            if (
                not stat.S_ISREG(before.st_mode)
                or before.st_nlink != 1
                or before.st_uid != os.geteuid()
                or stat.S_IMODE(before.st_mode) != 0o600
                or before.st_size != expected_size
            ):
                raise ResponseSecurityError(
                    "Unsafe existing evidence"
                )

            digest = sha256()
            total = 0

            while True:
                chunk = os.read(
                    fd, self.COPY_CHUNK_BYTES
                )

                if not chunk:
                    break

                total += len(chunk)

                if total > expected_size:
                    raise ResponseSecurityError(
                        "Existing evidence size mismatch"
                    )

                digest.update(chunk)

            if (
                total != expected_size
                or digest.hexdigest() != expected_digest
            ):
                raise ResponseSecurityError(
                    "Existing evidence integrity mismatch"
                )

            after = os.fstat(fd)

            current = os.stat(
                evidence_name,
                dir_fd=directory_fd,
                follow_symlinks=False,
            )

            if (
                self._source_signature(before)
                != self._source_signature(after)
                or self._source_signature(after)
                != self._source_signature(current)
            ):
                raise ResponseSecurityError(
                    "Existing evidence changed"
                )

            self._require_private_directory(directory_fd)

            return True

        finally:
            os.close(fd)


    def _digest_source_for_dedup(self, source_fd, before):
        """Calculate a bounded digest without modifying the source."""

        from hashlib import sha256

        if not 0 <= before.st_size <= self.MAX_FILE_BYTES:
            raise ResponseSecurityError(
                "Source exceeds file size limit"
            )

        digest = sha256()
        total = 0

        while True:
            chunk = os.read(
                source_fd, self.COPY_CHUNK_BYTES
            )

            if not chunk:
                break

            total += len(chunk)

            if (
                total > before.st_size
                or total > self.MAX_FILE_BYTES
            ):
                raise ResponseSecurityError(
                    "Source grew during duplicate detection"
                )

            digest.update(chunk)

        if (
            total != before.st_size
            or self._source_signature(before)
            != self._source_signature(os.fstat(source_fd))
        ):
            raise ResponseSecurityError(
                "Source changed during duplicate detection"
            )

        os.lseek(source_fd, 0, os.SEEK_SET)

        return digest.hexdigest()

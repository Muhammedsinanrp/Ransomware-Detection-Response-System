"""Read-only persistent execution identity validation."""

import json
import os
import stat
from pathlib import Path
from contextlib import ExitStack


class PersistentIdentityError(RuntimeError):
    """Persistent execution identity cannot be trusted."""


class PersistentExecutionIdentity:
    """Validate administrator-enrolled directory identities.

    This is a filesystem consistency control, not protection
    against arbitrary privileged or in-process code.
    """

    MANIFEST = Path(
        "/etc/rdrs/execution-identity.json"
    )

    MAX_BYTES = 8192

    DIRECTORIES = (
        ".",
        "data",
        "data/sandbox",
        "data/quarantine",
    )

    DIRECTORY_FLAGS = (
        os.O_RDONLY
        | os.O_DIRECTORY
        | os.O_NOFOLLOW
        | os.O_CLOEXEC
    )

    @staticmethod
    def _unique_object(pairs):
        result = {}

        for key, value in pairs:
            if key in result:
                raise PersistentIdentityError(
                    "Duplicate manifest key"
                )

            result[key] = value

        return result

    @classmethod
    def _parse(cls, payload):
        if (
            type(payload) is not bytes
            or not payload
            or len(payload) > cls.MAX_BYTES
        ):
            raise PersistentIdentityError(
                "Invalid manifest size"
            )

        try:
            manifest = json.loads(
                payload.decode("utf-8"),
                object_pairs_hook=cls._unique_object,
            )

        except (ValueError, RecursionError) as error:
            raise PersistentIdentityError(
                "Invalid manifest encoding"
            ) from error

        if (
            type(manifest) is not dict
            or set(manifest) != {
                "version",
                "root",
                "uid",
                "directories",
            }
            or type(manifest["version"]) is not int
            or manifest["version"] != 1
            or type(manifest["root"]) is not str
            or type(manifest["uid"]) is not int
            or manifest["uid"] <= 0
        ):
            raise PersistentIdentityError(
                "Invalid manifest schema"
            )

        root = manifest["root"]

        if (
            not root.startswith("/")
            or root.startswith("//")
            or "\x00" in root
            or str(Path(root)) != root
            or ".." in Path(root).parts
            or root == "/"
        ):
            raise PersistentIdentityError(
                "Invalid manifest root"
            )

        directories = manifest["directories"]

        if (
            type(directories) is not dict
            or set(directories) != set(cls.DIRECTORIES)
        ):
            raise PersistentIdentityError(
                "Invalid directory manifest"
            )

        for identity in directories.values():
            if (
                type(identity) is not list
                or len(identity) != 2
                or any(
                    type(value) is not int
                    or not 0 <= value <= 2**64 - 1
                    for value in identity
                )
                or identity[1] == 0
            ):
                raise PersistentIdentityError(
                    "Invalid directory identity"
                )

        return manifest

    @staticmethod
    def _validate_metadata(info, directory):
        expected_type = (
            stat.S_ISDIR if directory
            else stat.S_ISREG
        )

        if (
            not expected_type(info.st_mode)
            or info.st_uid != 0
            or stat.S_IMODE(info.st_mode) & 0o022
            or (
                not directory
                and info.st_nlink != 1
            )
        ):
            raise PersistentIdentityError(
                "Unsafe trust anchor metadata"
            )

    @classmethod
    def _read_manifest(cls):
        try:
            with ExitStack() as stack:
                fd = os.open(
                    "/", cls.DIRECTORY_FLAGS
                )
                stack.callback(os.close, fd)

                cls._validate_metadata(
                    os.fstat(fd), True
                )

                for component in (
                    cls.MANIFEST.parent.parts[1:]
                ):
                    fd = os.open(
                        component,
                        cls.DIRECTORY_FLAGS,
                        dir_fd=fd,
                    )
                    stack.callback(os.close, fd)

                    cls._validate_metadata(
                        os.fstat(fd), True
                    )

                manifest_fd = os.open(
                    cls.MANIFEST.name,
                    os.O_RDONLY
                    | os.O_NOFOLLOW
                    | os.O_NONBLOCK
                    | os.O_CLOEXEC,
                    dir_fd=fd,
                )
                stack.callback(
                    os.close, manifest_fd
                )

                before = os.fstat(manifest_fd)

                cls._validate_metadata(
                    before, False
                )

                if not (
                    0 < before.st_size <= cls.MAX_BYTES
                ):
                    raise PersistentIdentityError(
                        "Invalid manifest size"
                    )

                payload = bytearray()

                while len(payload) <= cls.MAX_BYTES:
                    chunk = os.read(
                        manifest_fd,
                        cls.MAX_BYTES + 1 - len(payload),
                    )

                    if not chunk:
                        break

                    payload.extend(chunk)

                after = os.fstat(manifest_fd)

                cls._validate_metadata(
                    after, False
                )

                def signature(info):
                    return (
                        info.st_dev,
                        info.st_ino,
                        info.st_uid,
                        info.st_mode,
                        info.st_nlink,
                        info.st_size,
                        info.st_mtime_ns,
                        info.st_ctime_ns,
                    )

                if (
                    signature(before) != signature(after)
                    or len(payload) != before.st_size
                    or len(payload) > cls.MAX_BYTES
                ):
                    raise PersistentIdentityError(
                        "Manifest changed during read"
                    )

                return bytes(payload)

        except OSError as error:
            raise PersistentIdentityError(
                "Trust anchor unavailable"
            ) from error

    @classmethod
    def validate(cls, root, identities):
        """Compare current identities with enrolled values."""

        if os.geteuid() == 0:
            raise PersistentIdentityError(
                "Privileged execution rejected"
            )

        manifest = cls._parse(
            cls._read_manifest()
        )

        if (
            type(root) is not type(Path())
            or str(root) != manifest["root"]
            or os.geteuid() != manifest["uid"]
        ):
            raise PersistentIdentityError(
                "Execution environment mismatch"
            )

        expected = tuple(
            tuple(manifest["directories"][name])
            for name in cls.DIRECTORIES
        )

        if (
            type(identities) is not tuple
            or len(identities) != len(expected)
            or any(
                type(identity) is not tuple
                or len(identity) != 2
                or any(
                    type(value) is not int
                    for value in identity
                )
                for identity in identities
            )
            or identities != expected
        ):
            raise PersistentIdentityError(
                "Persistent directory identity mismatch"
            )

        return True

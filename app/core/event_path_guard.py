"""Sandbox boundary checks for filesystem telemetry."""

from pathlib import Path

from app.database.event_storage import validate_path


class EventPathError(ValueError):
    """Filesystem telemetry path rejected."""


def validate_event_path(file_path, sandbox_root):
    """Validate an observed path, including deleted files."""
    try:
        raw = validate_path(file_path)
        root = Path(sandbox_root).resolve(strict=True)

        if not root.is_dir():
            raise EventPathError("Invalid sandbox root")

        candidate = Path(raw)

        if ".." in candidate.parts:
            raise EventPathError("Path traversal rejected")

        if not candidate.is_absolute():
            candidate = Path.cwd() / candidate

        if not candidate.is_relative_to(root):
            raise EventPathError("Path outside sandbox")

        relative = candidate.relative_to(root)

        if not relative.parts:
            raise EventPathError("Sandbox root is not a file")

        current = root

        for component in relative.parts:
            current = current / component

            if current.is_symlink():
                raise EventPathError("Symbolic link rejected")

        resolved = candidate.resolve(strict=False)

        if not resolved.is_relative_to(root):
            raise EventPathError("Resolved path outside sandbox")

        if resolved.is_dir():
            raise EventPathError("Directory event rejected")

        return str(resolved)

    except EventPathError:
        raise

    except (ValueError, TypeError, OSError, RuntimeError) as error:
        raise EventPathError(
            "Filesystem path validation failed"
        ) from error


def validate_event_paths(
    event_type,
    file_path,
    sandbox_root,
    *,
    destination_path=None,
):
    """Validate source and destination telemetry paths."""
    if event_type not in (
        "created", "modified", "deleted", "moved"
    ):
        raise EventPathError("Unsupported event type")

    source = validate_event_path(file_path, sandbox_root)

    if event_type == "moved":
        destination = validate_event_path(
            destination_path,
            sandbox_root,
        )
    elif destination_path is not None:
        raise EventPathError("Unexpected destination path")
    else:
        destination = None

    return source, destination

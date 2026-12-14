"""Persistent byte/line offset state management for sequential log collection."""

from datetime import UTC, datetime
from pathlib import Path

from scripts.collector.models import FileCursor, OffsetState


class CursorTruncatedError(RuntimeError):
    """Raised when a tracked log file was truncated or rotated unexpectedly."""

    def __init__(
        self,
        channel_key: str,
        expected_offset: int,
        actual_size: int,
        expected_inode: int | None,
        actual_inode: int,
    ) -> None:
        self.channel_key = channel_key
        self.expected_offset = expected_offset
        self.actual_size = actual_size
        self.expected_inode = expected_inode
        self.actual_inode = actual_inode
        super().__init__(
            f"{channel_key}: log file truncated or rotated "
            f"(cursor={expected_offset}, size={actual_size}, "
            f"expected_inode={expected_inode}, actual_inode={actual_inode})"
        )


class OffsetStateManager:
    """Loads, validates, updates, and atomically persists offset_state.json."""

    def __init__(self, state_path: Path, run_id: str) -> None:
        self.state_path = state_path
        self.run_id = run_id
        self.state = self.load()

    def load(self) -> OffsetState:
        """Load persisted offset state if present, otherwise return empty state."""
        if self.state_path.is_file():
            raw_text = self.state_path.read_text(encoding="utf-8")
            loaded = OffsetState.model_validate_json(raw_text)
            return loaded
        return OffsetState(run_id=self.run_id)

    def get_cursor(
        self,
        channel_key: str,
        file_path: Path,
        reset_on_truncate: bool = False,
    ) -> FileCursor:
        """Return validated FileCursor for a log file, detecting truncation/rotation."""
        stat_info = file_path.stat()
        now = datetime.now(UTC)

        existing = self.state.cursors.get(channel_key)
        if existing is not None:
            size_shrunk = stat_info.st_size < existing.byte_offset
            inode_changed = (
                existing.inode is not None and existing.inode != stat_info.st_ino
            )
            if size_shrunk or inode_changed:
                if reset_on_truncate:
                    fresh = FileCursor(
                        source_file=str(file_path),
                        inode=stat_info.st_ino,
                        byte_offset=0,
                        line_offset=0,
                        updated_at=now,
                    )
                    self.state.cursors[channel_key] = fresh
                    return fresh
                raise CursorTruncatedError(
                    channel_key=channel_key,
                    expected_offset=existing.byte_offset,
                    actual_size=stat_info.st_size,
                    expected_inode=existing.inode,
                    actual_inode=stat_info.st_ino,
                )
            return existing

        return FileCursor(
            source_file=str(file_path),
            inode=stat_info.st_ino,
            byte_offset=0,
            line_offset=0,
            updated_at=now,
        )

    def update_cursor(
        self,
        channel_key: str,
        file_path: Path,
        byte_offset: int,
        line_offset: int,
    ) -> FileCursor:
        """Update in-memory cursor position for a channel."""
        inode: int | None = file_path.stat().st_ino if file_path.is_file() else None
        cursor = FileCursor(
            source_file=str(file_path),
            inode=inode,
            byte_offset=byte_offset,
            line_offset=line_offset,
            updated_at=datetime.now(UTC),
        )
        self.state.cursors[channel_key] = cursor
        return cursor

    def save(self) -> None:
        """Atomically persist offset state JSON without using ignored *.tmp names."""
        self.state_path.parent.mkdir(parents=True, exist_ok=True)
        part_path = self.state_path.with_name(f".{self.state_path.name}.part")
        part_path.write_text(
            self.state.model_dump_json(indent=2) + "\n",
            encoding="utf-8",
        )
        part_path.replace(self.state_path)

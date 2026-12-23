from chomper.exceptions import SystemOperationFailed

from chomper.os.posix.error import SyscallError
from chomper.os.posix.file import OpenFileDescription


class Pipe:
    MAX_BUFFER_SIZE = 1024 * 16

    def __init__(self):
        self.buffer = bytearray()

        self.read_end_count = 1
        self.write_end_count = 1

    @staticmethod
    def _would_block_error() -> SystemOperationFailed:
        return SystemOperationFailed(
            "Resource temporarily unavailable", SyscallError.EAGAIN
        )

    @staticmethod
    def _broken_pipe() -> SystemOperationFailed:
        return SystemOperationFailed("Broken pipe", SyscallError.EPIPE)

    def read(self, size: int) -> bytes:
        if not size:
            return b""

        if not self.buffer:
            if not self.write_end_count:
                return b""

            raise self._would_block_error()

        data = bytes(self.buffer[:size])
        del self.buffer[:size]

        return data

    def write(self, data: bytes, blocking: bool = False) -> int:
        if not self.read_end_count:
            raise self._broken_pipe()

        free = max(self.MAX_BUFFER_SIZE - len(self.buffer), 0)

        if len(data) > free and not blocking:
            if not free:
                raise self._would_block_error()

            data = data[:free]

        self.buffer += data

        return len(data)


class PipeDescription(OpenFileDescription):
    """File descriptor bound to one end of a pipe."""

    def __init__(self, pipe: Pipe):
        super().__init__()

        self.pipe = pipe


class PipeReadDescription(PipeDescription):
    """Read end of a pipe."""

    def read(self, size: int) -> bytes:
        return self.pipe.read(size)

    def close(self):
        self.pipe.read_end_count -= 1


class PipeWriteDescription(PipeDescription):
    """Write end of a pipe."""

    def write(self, data: bytes) -> int:
        return self.pipe.write(data, blocking=self.blocking)

    def close(self):
        self.pipe.write_end_count -= 1

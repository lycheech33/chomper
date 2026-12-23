import os
import socket
from abc import ABC
from dataclasses import dataclass
from typing import Any, Optional, Tuple

from chomper.exceptions import SystemOperationFailed

from .device import DeviceFile
from .error import SyscallError


@dataclass
class FileProperty:
    path: str
    is_dir: bool
    readable: bool
    writeable: bool
    executable: bool


class OpenFileDescription(ABC):
    def __init__(self, path: str = "", blocking: bool = True):
        self.path = path

        self.blocking = blocking

        self.ref_count = 1

    @staticmethod
    def _unsupported_error(operation: str) -> SystemOperationFailed:
        return SystemOperationFailed(f"Not support {operation}", SyscallError.EBADF)

    def read(self, size: int) -> bytes:
        raise self._unsupported_error("read")

    def write(self, data: bytes) -> int:
        raise self._unsupported_error("write")

    def seek(self, offset: int, whence: int) -> int:
        raise self._unsupported_error("seek")

    def close(self):
        pass


class RegularFileDescription(OpenFileDescription):
    def __init__(self, real_fd: int, path: str):
        super().__init__(path)

        self.real_fd = real_fd

    def read(self, size: int) -> bytes:
        return os.read(self.real_fd, size)

    def write(self, data: bytes) -> int:
        return os.write(self.real_fd, data)

    def seek(self, offset: int, whence: int):
        return os.lseek(self.real_fd, offset, whence)

    def close(self):
        try:
            os.close(self.real_fd)
        except OSError:
            pass


class DirectoryDescription(OpenFileDescription):
    pass


class DeviceDescription(OpenFileDescription):
    def __init__(self, device: DeviceFile, path: str):
        super().__init__(path)

        self.device = device

    def read(self, size: int) -> bytes:
        if not self.device.readable():
            raise self._unsupported_error("read")

        result = self.device.read(size)
        if result is None:
            return b""

        return result

    def write(self, data: bytes) -> int:
        if not self.device.writable():
            raise self._unsupported_error("write")

        result = self.device.write(data)
        if result is None:
            return 0

        return result

    def seek(self, offset: int, whence: int) -> int:
        if not self.device.seekable():
            raise self._unsupported_error("seek")

        return self.device.seek(offset, whence)


class SocketDescription(OpenFileDescription):
    def __init__(
        self,
        sock: Optional[socket.socket] = None,
        family: int = 0,
        blocking: bool = True,
    ):
        super().__init__(blocking=blocking)

        self.sock = sock
        self.family = family

        self.recv_timeout: Optional[float] = None
        self.send_timeout: Optional[float] = None

    @property
    def inner_sock(self) -> socket.socket:
        if self.sock is None:
            raise self._unsupported_error("socket")
        return self.sock

    def _set_timeout(self, timeout: Optional[float]):
        if not self.blocking:
            timeout = 0.0

        self.inner_sock.settimeout(timeout)

    def connect(self, address: Tuple[str, int]):
        self._set_timeout(None)

        self.inner_sock.connect(address)

    def accept(self) -> Tuple[socket.socket, Any]:
        self._set_timeout(None)

        return self.inner_sock.accept()

    def read(self, size: int, flags: int = 0) -> bytes:
        self._set_timeout(self.recv_timeout)

        return self.inner_sock.recv(size, flags)

    def write(self, data: bytes) -> int:
        self._set_timeout(self.send_timeout)

        return self.inner_sock.send(data)

    def close(self):
        if self.sock is not None:
            self.sock.close()

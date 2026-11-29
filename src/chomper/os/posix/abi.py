import ctypes
import os
from dataclasses import dataclass
from typing import Protocol


class PosixConst(Protocol):
    # Address families
    AF_UNIX: int
    AF_INET: int
    AF_INET6: int

    # Socket types
    SOCK_STREAM: int

    # Internet protocols
    IPPROTO_IP: int
    IPPROTO_ICMP: int
    IPPROTO_TCP: int

    # Socket options
    SOL_SOCKET: int
    SO_SNDTIMEO: int
    SO_RCVTIMEO: int

    # Message flags
    MSG_PEEK: int

    # Shutdown how
    SHUT_RD: int
    SHUT_WR: int
    SHUT_RDWR: int

    # File control commands
    F_GETFL: int
    F_SETFL: int
    F_GETLK: int
    F_SETLK: int
    F_GETPATH: int

    # File lock types
    F_UNLCK: int

    # File open flags
    O_RDONLY: int
    O_WRONLY: int
    O_RDWR: int
    O_NONBLOCK: int

    # Access mode
    R_OK: int
    W_OK: int
    X_OK: int

    # Special directory fd
    AT_FDCWD: int


class StatProto(Protocol):
    @classmethod
    def from_stat_result(cls, st: os.stat_result) -> ctypes.Structure: ...

    @classmethod
    def from_device(cls, entry) -> ctypes.Structure: ...


class StatfsProto(Protocol):
    @classmethod
    def from_path(cls, emu, path: str) -> ctypes.Structure: ...


class SockaddrProto(Protocol):
    sa_family: int


class SockaddrInProto(Protocol):
    @classmethod
    def from_endpoint(cls, emu, address: str, port: int) -> ctypes.Structure: ...


class FlockProto(Protocol):
    @classmethod
    def from_lock_type(cls, lock_type: int) -> ctypes.Structure: ...


class TimevalProto(Protocol):
    @classmethod
    def from_seconds(cls, seconds: int, microseconds: int) -> ctypes.Structure: ...


@dataclass
class PosixStructs:
    stat: type[StatProto]
    statfs: type[StatfsProto]
    sockaddr: type[SockaddrProto]
    sockaddr_in: type[SockaddrInProto]
    flock: type[FlockProto]
    timeval: type[TimevalProto]

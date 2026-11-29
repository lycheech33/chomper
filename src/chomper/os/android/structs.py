import ctypes
import os
import socket
import sys

from chomper.os.posix.abi import PosixStructs


class Timespec(ctypes.Structure):
    _fields_ = [
        ("tv_sec", ctypes.c_int64),
        ("tv_nsec", ctypes.c_int64),
    ]

    @classmethod
    def from_time_ns(cls, time_ns: int) -> "Timespec":
        """Create a Timespec structure from nanoseconds."""
        return cls(
            tv_sec=time_ns // (10**9),
            tv_nsec=time_ns % (10**9),
        )

    def to_seconds(self) -> float:
        return float(self.tv_sec) + float(self.tv_nsec) / 1e9


class Stat64(ctypes.Structure):
    _fields_ = [
        ("st_dev", ctypes.c_int64),
        ("st_ino", ctypes.c_uint64),
        ("st_mode", ctypes.c_uint32),
        ("st_nlink", ctypes.c_uint32),
        ("st_uid", ctypes.c_uint32),
        ("st_gid", ctypes.c_uint32),
        ("st_rdev", ctypes.c_int32),
        ("__pad1", ctypes.c_uint64),
        ("st_size", ctypes.c_int64),
        ("st_blksize", ctypes.c_int32),
        ("__pad2", ctypes.c_int32),
        ("st_blocks", ctypes.c_int64),
        ("st_atim", Timespec),
        ("st_mtim", Timespec),
        ("st_ctim", Timespec),
        ("__unused4", ctypes.c_uint32),
        ("__unused5", ctypes.c_uint32),
    ]

    @classmethod
    def from_stat_result(cls, st: os.stat_result) -> "Stat64":
        if sys.platform == "win32":
            block_size = 4096

            rdev = 0
            blocks = st.st_size // (block_size // 8) + 1
            blksize = block_size
        else:
            rdev = st.st_rdev
            blocks = st.st_blocks
            blksize = st.st_blksize

        atime = Timespec.from_time_ns(st.st_atime_ns)
        mtime = Timespec.from_time_ns(st.st_mtime_ns)
        ctime = Timespec.from_time_ns(st.st_ctime_ns)

        return cls(
            st_dev=st.st_dev,
            st_ino=st.st_ino,
            st_mode=st.st_mode,
            st_nlink=st.st_nlink,
            st_uid=st.st_uid,
            st_gid=st.st_gid,
            st_rdev=rdev,
            st_size=st.st_size,
            st_blksize=blksize,
            st_blocks=blocks,
            st_atim=atime,
            st_mtim=mtime,
            st_ctim=ctime,
        )

    @classmethod
    def from_device(cls, entry) -> "Stat64":
        empty = Timespec.from_time_ns(0)

        return cls(
            st_dev=0,
            st_ino=0,
            st_mode=0x2000,
            st_nlink=0,
            st_uid=0,
            st_gid=0,
            st_rdev=0,
            st_size=0,
            st_blksize=0,
            st_blocks=0,
            st_atim=empty,
            st_mtim=empty,
            st_ctim=empty,
        )


class Statfs64(ctypes.Structure):
    _fields_ = [
        ("f_type", ctypes.c_int32),
        ("f_bsize", ctypes.c_int32),
        ("f_blocks", ctypes.c_uint64),
        ("f_bfree", ctypes.c_uint64),
        ("f_bavail", ctypes.c_uint64),
        ("f_files", ctypes.c_uint64),
        ("f_ffree", ctypes.c_uint64),
        ("f_fsid", ctypes.c_uint64),
        ("f_namelen", ctypes.c_int32),
        ("f_frsize", ctypes.c_int32),
        ("f_flags", ctypes.c_int32),
        ("f_spare", ctypes.c_int32 * 4),
    ]

    @classmethod
    def from_path(cls, emu, path: str) -> "Statfs64":
        raise NotImplementedError


# sys/socket.h


class Sockaddr(ctypes.Structure):
    sa_family: int

    _fields_ = [
        ("sa_family", ctypes.c_uint16),
        ("sa_data", ctypes.c_char * 14),
    ]


# netinet/in.h


class SockaddrIn(ctypes.Structure):
    _fields_ = [
        ("sin_family", ctypes.c_uint16),
        ("sin_port", ctypes.c_uint16),
        ("sin_addr", ctypes.c_uint32),
        ("sin_zero", ctypes.c_char * 8),
    ]

    @classmethod
    def from_endpoint(cls, emu, address: str, port: int) -> "SockaddrIn":
        return cls(
            sin_family=emu.os.const.AF_INET,
            sin_port=socket.htons(port),
            sin_addr=int.from_bytes(socket.inet_aton(address), "little"),
        )


class Dirent(ctypes.Structure):
    _fields_ = [
        ("d_ino", ctypes.c_uint64),
        ("d_seekoff", ctypes.c_uint64),
        ("d_reclen", ctypes.c_uint16),
        ("d_type", ctypes.c_uint8),
        ("d_name", ctypes.c_char * 256),
    ]


# fcntl.h


class Flock(ctypes.Structure):
    _fields_ = [
        ("l_type", ctypes.c_int16),
        ("l_whence", ctypes.c_int16),
        ("l_start", ctypes.c_int64),
        ("l_len", ctypes.c_int64),
        ("l_pid", ctypes.c_int32),
    ]

    @classmethod
    def from_lock_type(cls, lock_type: int) -> "Flock":
        return cls(
            l_start=0,
            l_len=0,
            l_pid=0,
            l_type=lock_type,
            l_whence=0,
        )


# sys/time.h


class Timeval(ctypes.Structure):
    _fields_ = [
        ("tv_sec", ctypes.c_int64),
        ("tv_usec", ctypes.c_int64),
    ]

    @classmethod
    def from_seconds(cls, seconds: int, microseconds: int) -> "Timeval":
        return cls(tv_sec=seconds, tv_usec=microseconds)


android_structs = PosixStructs(
    stat=Stat64,
    statfs=Statfs64,
    sockaddr=Sockaddr,
    sockaddr_in=SockaddrIn,
    flock=Flock,
    timeval=Timeval,
)

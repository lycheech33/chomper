import ctypes
import os
import random
import sys
import time
from typing import Dict, Optional

from chomper.arch import arm64_arch
from chomper.const import TLS_ADDRESS
from chomper.exceptions import SystemOperationFailed
from chomper.loader import ELFLoader
from chomper.os.posix import FileProperty, PosixOs
from chomper.os.posix.device import NullDevice, RandomDevice, UrandomDevice
from chomper.os.posix.error import SyscallError
from chomper.os.posix.file import DirectoryDescription
from chomper.utils import log_call, struct_to_bytes

from . import const
from .hooks import get_hooks
from .structs import Dirent, Timespec, android_structs
from .syscall import AndroidSyscallHandler


ENVIRON_VARIABLES = """"""

# Virtual device files
DEVICES_FILES = {
    "/dev/null": NullDevice,
    "/dev/random": RandomDevice,
    "/dev/urandom": UrandomDevice,
}

FILE_PROPERTIES = [
    # path, is_dir, readable, writeable, executable
    ("/", True, True, True, False),
]


class AndroidOs(PosixOs):
    """Provide Android environment."""

    def __init__(self, emu, rootfs_path: Optional[str] = None):
        super().__init__(emu, const, android_structs, rootfs_path)

        self._loader = ELFLoader(self.emu)
        self._syscall_handler = AndroidSyscallHandler(self.emu)

        self._uid = random.randint(10000, 20000)

        self._pid = random.randint(1000, 2000)

        self._dir_read_offset: Dict[int, int] = {}

    @property
    def loader(self) -> ELFLoader:
        return self._loader

    @property
    def syscall_handler(self) -> AndroidSyscallHandler:
        return self._syscall_handler

    def get_errno(self) -> int:
        return self.emu.read_s32(TLS_ADDRESS + 0x10)

    def set_errno(self, value: int):
        self.emu.write_s32(TLS_ADDRESS + 0x10, value)

    @staticmethod
    def _resolve_flags(flags: int) -> int:
        """Create flags that will be actually passed into the host machine.

        On Windows, the meaning of flags is different with Unix-like operating systems.
        """
        _flags = 0

        access_mode = flags & 3
        if access_mode == 0:
            _flags |= os.O_RDONLY
        elif access_mode == 1:
            _flags |= os.O_WRONLY
        elif access_mode == 2:
            _flags |= os.O_RDWR

        if flags & 0x400:
            _flags |= os.O_APPEND
        if flags & 0x40:
            _flags |= os.O_CREAT
        if flags & 0x200:
            _flags |= os.O_TRUNC
        if flags & 0x80:
            _flags |= os.O_EXCL

        if sys.platform == "win32":
            _flags |= os.O_BINARY

        return _flags

    def getuid(self) -> int:
        return self._uid

    def getgid(self) -> int:
        return self._uid

    def getpid(self) -> int:
        return self._pid

    def getpgid(self) -> int:
        return 1

    def gettid(self) -> int:
        return self._pid

    @log_call
    def getdents(self, fd: int) -> Optional[bytes]:
        description = self._get_file_description(fd)

        if not isinstance(description, DirectoryDescription):
            raise SystemOperationFailed(f"Not a directory: {fd}", SyscallError.ENOTDIR)

        real_path = self._get_real_path(description.path)

        if fd in self._dir_read_offset:
            offset = self._dir_read_offset[fd]
        else:
            offset = 0

        dir_entries = list(os.scandir(real_path))
        if offset >= len(dir_entries):
            if fd in self._dir_read_offset:
                del self._dir_read_offset[fd]
            return None

        dir_entry = dir_entries[offset]
        self._dir_read_offset[fd] = offset + 1

        # On 64-bit architectures, dirent and linux_dirent64 are the same.
        dirent = Dirent(
            d_ino=dir_entry.inode(),
            d_seekoff=0,
            d_reclen=ctypes.sizeof(Dirent),
            d_type=(4 if dir_entry.is_dir() else 0),
            d_name=dir_entry.name.encode("utf-8"),
        )
        return struct_to_bytes(dirent)

    @log_call
    def clock_gettime(self) -> bytes:
        time_ns = time.time_ns()
        ts = Timespec.from_time_ns(time_ns)
        return struct_to_bytes(ts)

    @log_call
    def clock_getres(self) -> bytes:
        ts = Timespec(
            tv_sec=0,
            tv_nsec=1,
        )
        return struct_to_bytes(ts)

    def _setup_tls(self):
        """Initialize thread local storage (TLS)."""
        if self.emu.arch == arm64_arch:
            thread_addr = self.emu.create_buffer(0x18)
            errno_addr = self.emu.create_buffer(0x4)

            self.emu.write_u32(thread_addr + 0x10, self.gettid())
            self.emu.write_u32(thread_addr + 0x14, self.getpid())

            self.emu.write_pointer(TLS_ADDRESS + 0x8, thread_addr)
            self.emu.write_pointer(TLS_ADDRESS + 0x10, errno_addr)

    def _setup_file_properties(self):
        """Initialize file properties."""
        for path, is_dir, readable, writeable, executable in FILE_PROPERTIES:
            file_prop = FileProperty(
                path=path,
                is_dir=is_dir,
                readable=readable,
                writeable=writeable,
                executable=executable,
            )
            self.add_file_property(file_prop)

    def _load_libc(self) -> bool:
        """Attempt to load libc."""
        if not self.rootfs_path:
            return False

        if self.emu.arch == arm64_arch:
            lib_dir = "system/lib64"
        else:
            lib_dir = "system/lib"

        libc_path = os.path.join(self.rootfs_path, lib_dir, "libc.so")

        if not os.path.exists(libc_path):
            return False

        self.emu.load_module(libc_path, exec_init_array=False)
        return True

    def _create_fp(self, fd: int, mode: str, unbuffered: bool = False) -> int:
        """Wrap file descriptor to file object by calling `fdopen`."""
        with self.emu.memory_scope() as mem:
            mode_ptr = mem.create_string(mode)

            fp = self.emu.call_symbol("fdopen", fd, mode_ptr)
            flags = self.emu.read_u32(fp + 16)

            if unbuffered:
                flags |= 0x2

            self.emu.write_u32(fp + 16, flags)
            return fp

    def _setup_stdio(self):
        """Convert standard Input/Output file descriptors to FILE objects and assign
        them to target symbols.
        """
        stdin = self.emu.get_symbol("stdin")
        stdout = self.emu.get_symbol("stdout")
        stderr = self.emu.get_symbol("stderr")

        if self._stdin_fd:
            stdin_fp = self._create_fp(self._stdin_fd, "r")
            self.emu.write_pointer(stdin.address, stdin_fp)

        stdout_fp = self._create_fp(self._stdout_fd, "w", unbuffered=True)
        self.emu.write_pointer(stdout.address, stdout_fp)

        stderr_fp = self._create_fp(self._stderr_fd, "w", unbuffered=True)
        self.emu.write_pointer(stderr.address, stderr_fp)

    def _setup_environ(self):
        """Initialize global symbol `environ`."""
        environ_ptr = self.emu.create_buffer(8)
        self.emu.write_pointer(environ_ptr, self._create_environ(ENVIRON_VARIABLES))

        environ = self.emu.get_symbol("environ")
        self.emu.write_pointer(environ.address, environ_ptr)

    def initialize(self):
        # Setup hooks
        self.emu.hooks.update(get_hooks())

        # Mount virtual device files
        self.mount_devices(DEVICES_FILES)

        self._setup_tls()
        self._setup_file_properties()

        if self._load_libc():
            self._setup_stdio()
            self._setup_environ()

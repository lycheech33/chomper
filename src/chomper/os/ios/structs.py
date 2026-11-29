import ctypes
import os
import socket
import sys

from chomper.os.posix.abi import PosixStructs

from . import const


class Timespec(ctypes.Structure):
    _fields_ = [
        ("tv_sec", ctypes.c_int64),
        ("tv_nsec", ctypes.c_int64),
    ]

    @classmethod
    def from_time_ns(cls, time_ns: int) -> "Timespec":
        return cls(
            tv_sec=time_ns // (10**9),
            tv_nsec=time_ns % (10**9),
        )

    def to_seconds(self) -> float:
        return float(self.tv_sec) + float(self.tv_nsec) / 1e9


class MachHeader64(ctypes.Structure):
    _fields_ = [
        ("magic", ctypes.c_uint32),
        ("cputype", ctypes.c_int32),
        ("cpusubtype", ctypes.c_int32),
        ("filetype", ctypes.c_uint32),
        ("ncmds", ctypes.c_uint32),
        ("sizeofcmds", ctypes.c_uint32),
        ("flags", ctypes.c_uint32),
        ("reserved", ctypes.c_uint32),
    ]


# dlfcn.h


class DlInfo(ctypes.Structure):
    _fields_ = [
        ("dli_fname", ctypes.c_uint64),
        ("dli_fbase", ctypes.c_uint64),
        ("dli_sname", ctypes.c_uint64),
        ("dli_saddr", ctypes.c_uint64),
    ]


# ifaddrs.h


class Ifaddrs(ctypes.Structure):
    _fields_ = [
        ("ifa_next", ctypes.c_uint64),
        ("ifa_name", ctypes.c_uint64),
        ("ifa_flags", ctypes.c_uint32),
        ("ifa_addr", ctypes.c_uint64),
        ("ifa_netmask", ctypes.c_uint64),
        ("ifa_dstaddr", ctypes.c_uint64),
        ("ifa_data", ctypes.c_uint64),
    ]


# sys/_types/_timeval32.h


class Timeval32(ctypes.Structure):
    _fields_ = [
        ("tv_sec", ctypes.c_int32),
        ("tv_usec", ctypes.c_int32),
    ]


# net/if.h


class IfData(ctypes.Structure):
    _pack_ = 4
    _fields_ = [
        ("ifi_type", ctypes.c_uint8),
        ("ifi_typelen", ctypes.c_uint8),
        ("ifi_physical", ctypes.c_uint8),
        ("ifi_addrlen", ctypes.c_uint8),
        ("ifi_hdrlen", ctypes.c_uint8),
        ("ifi_recvquota", ctypes.c_uint8),
        ("ifi_xmitquota", ctypes.c_uint8),
        ("ifi_unused1", ctypes.c_uint8),
        ("ifi_mtu", ctypes.c_uint32),
        ("ifi_metric", ctypes.c_uint32),
        ("ifi_baudrate", ctypes.c_uint32),
        ("ifi_ipackets", ctypes.c_uint32),
        ("ifi_ierrors", ctypes.c_uint32),
        ("ifi_opackets", ctypes.c_uint32),
        ("ifi_oerrors", ctypes.c_uint32),
        ("ifi_collisions", ctypes.c_uint32),
        ("ifi_ibytes", ctypes.c_uint32),
        ("ifi_obytes", ctypes.c_uint32),
        ("ifi_imcasts", ctypes.c_uint32),
        ("ifi_omcasts", ctypes.c_uint32),
        ("ifi_iqdrops", ctypes.c_uint32),
        ("ifi_noproto", ctypes.c_uint32),
        ("ifi_recvtiming", ctypes.c_uint32),
        ("ifi_xmittiming", ctypes.c_uint32),
        ("ifi_lastchange", Timeval32),
        ("ifi_unused2", ctypes.c_uint32),
        ("ifi_hwassist", ctypes.c_uint32),
        ("ifi_reserved1", ctypes.c_uint32),
        ("ifi_reserved2", ctypes.c_uint32),
    ]


class IfData64(ctypes.Structure):
    _pack_ = 4
    _fields_ = [
        ("ifi_type", ctypes.c_uint8),
        ("ifi_typelen", ctypes.c_uint8),
        ("ifi_physical", ctypes.c_uint8),
        ("ifi_addrlen", ctypes.c_uint8),
        ("ifi_hdrlen", ctypes.c_uint8),
        ("ifi_recvquota", ctypes.c_uint8),
        ("ifi_xmitquota", ctypes.c_uint8),
        ("ifi_unused1", ctypes.c_uint8),
        ("ifi_mtu", ctypes.c_uint32),
        ("ifi_metric", ctypes.c_uint32),
        ("ifi_baudrate", ctypes.c_uint64),
        ("ifi_ipackets", ctypes.c_uint64),
        ("ifi_ierrors", ctypes.c_uint64),
        ("ifi_opackets", ctypes.c_uint64),
        ("ifi_oerrors", ctypes.c_uint64),
        ("ifi_collisions", ctypes.c_uint64),
        ("ifi_ibytes", ctypes.c_uint64),
        ("ifi_obytes", ctypes.c_uint64),
        ("ifi_imcasts", ctypes.c_uint64),
        ("ifi_omcasts", ctypes.c_uint64),
        ("ifi_iqdrops", ctypes.c_uint64),
        ("ifi_noproto", ctypes.c_uint64),
        ("ifi_recvtiming", ctypes.c_uint32),
        ("ifi_xmittiming", ctypes.c_uint32),
        ("ifi_lastchange", Timeval32),
    ]


class IfMsghdr(ctypes.Structure):
    _fields_ = [
        ("ifm_msglen", ctypes.c_uint16),
        ("ifm_version", ctypes.c_uint8),
        ("ifm_type", ctypes.c_uint8),
        ("ifm_addrs", ctypes.c_uint32),
        ("ifm_flags", ctypes.c_uint32),
        ("ifm_index", ctypes.c_uint16),
        ("ifm_data", IfData),
    ]


class IfaMsghdr(ctypes.Structure):
    _fields_ = [
        ("ifam_msglen", ctypes.c_uint16),
        ("ifam_version", ctypes.c_uint8),
        ("ifam_type", ctypes.c_uint8),
        ("ifam_addrs", ctypes.c_uint32),
        ("ifam_flags", ctypes.c_uint32),
        ("ifam_index", ctypes.c_uint16),
        ("ifam_metric", ctypes.c_uint32),
    ]


class IfMsghdr2(ctypes.Structure):
    _fields_ = [
        ("ifm_msglen", ctypes.c_uint16),
        ("ifm_version", ctypes.c_uint8),
        ("ifm_type", ctypes.c_uint8),
        ("ifm_addrs", ctypes.c_uint32),
        ("ifm_flags", ctypes.c_uint32),
        ("ifm_index", ctypes.c_uint16),
        ("ifm_snd_len", ctypes.c_uint32),
        ("ifm_snd_maxlen", ctypes.c_uint32),
        ("ifm_snd_drops", ctypes.c_uint32),
        ("ifm_timer", ctypes.c_uint32),
        ("ifm_data", IfData64),
    ]


# net/if_dl.h


class SockaddrDl(ctypes.Structure):
    _fields_ = [
        ("sdl_len", ctypes.c_uint8),
        ("sdl_family", ctypes.c_uint8),
        ("sdl_index", ctypes.c_uint16),
        ("sdl_type", ctypes.c_uint8),
        ("sdl_nlen", ctypes.c_uint8),
        ("sdl_alen", ctypes.c_uint8),
        ("sdl_slen", ctypes.c_uint8),
        ("sdl_data", ctypes.c_char * 12),
    ]


# netinet.h


class SockaddrIn(ctypes.Structure):
    _fields_ = [
        ("sin_len", ctypes.c_uint8),
        ("sin_family", ctypes.c_uint8),
        ("sin_port", ctypes.c_uint16),
        ("sin_addr", ctypes.c_uint32),
        ("sin_zero", ctypes.c_char * 8),
    ]

    @classmethod
    def from_endpoint(cls, emu, address: str, port: int) -> "SockaddrIn":
        return cls(
            sin_len=ctypes.sizeof(cls),
            sin_family=emu.os.const.AF_INET,
            sin_port=socket.htons(port),
            sin_addr=int.from_bytes(socket.inet_aton(address), "little"),
        )


# netinet6/in6.h


class SockaddrIn6(ctypes.Structure):
    _fields_ = [
        ("sin6_len", ctypes.c_uint8),
        ("sin6_family", ctypes.c_uint8),
        ("sin6_port", ctypes.c_uint16),
        ("sin6_flowinfo", ctypes.c_uint32),
        ("sin6_addr", ctypes.c_char * 16),
        ("sin6_scope_id", ctypes.c_uint32),
    ]


# sys/_types/_fsid_t.h


class Fsid(ctypes.Structure):
    _fields_ = [
        ("val", ctypes.c_int32 * 2),
    ]


# sys/_types/_timeval.h


class Timeval(ctypes.Structure):
    _fields_ = [
        ("tv_sec", ctypes.c_int64),
        ("tv_usec", ctypes.c_int32),
    ]

    @classmethod
    def from_seconds(cls, seconds: int, microseconds: int) -> "Timeval":
        return cls(tv_sec=seconds, tv_usec=microseconds)

    def to_seconds(self) -> float:
        return float(self.tv_sec) + float(self.tv_usec) / 1e6


# sys/attr.h


class Attrlist(ctypes.Structure):
    _fields_ = [
        ("bitmapcount", ctypes.c_uint16),
        ("reserved", ctypes.c_uint16),
        ("commonattr", ctypes.c_uint32),
        ("volattr", ctypes.c_uint32),
        ("dirattr", ctypes.c_uint32),
        ("fileattr", ctypes.c_uint32),
        ("forkattr", ctypes.c_uint32),
    ]


# sys/dirent.h


class Dirent(ctypes.Structure):
    _fields_ = [
        ("d_ino", ctypes.c_uint64),
        ("d_seekoff", ctypes.c_uint64),
        ("d_reclen", ctypes.c_uint16),
        ("d_namlen", ctypes.c_uint16),
        ("d_type", ctypes.c_uint8),
        ("d_name", ctypes.c_char * 1024),
    ]


# sys/event.h


class Kevent(ctypes.Structure):
    _pack_ = 4
    _fields_ = [
        ("ident", ctypes.c_uint64),
        ("filter", ctypes.c_int16),
        ("flags", ctypes.c_uint16),
        ("fflags", ctypes.c_uint32),
        ("data", ctypes.c_int64),
        ("udata", ctypes.c_uint64),
    ]


class Kevent64(ctypes.Structure):
    _fields_ = [
        ("ident", ctypes.c_uint64),
        ("filter", ctypes.c_int16),
        ("flags", ctypes.c_uint16),
        ("fflags", ctypes.c_uint32),
        ("data", ctypes.c_int64),
        ("udata", ctypes.c_uint64),
        ("ext", ctypes.c_uint64 * 2),
    ]


# sys/fcntl.h


class Flock(ctypes.Structure):
    _fields_ = [
        ("l_start", ctypes.c_int64),
        ("l_len", ctypes.c_int64),
        ("l_pid", ctypes.c_int32),
        ("l_type", ctypes.c_int16),
        ("l_whence", ctypes.c_int16),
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


# sys/proc_info.h


class ProcBsdinfo(ctypes.Structure):
    _fields_ = [
        ("pbi_flags", ctypes.c_uint32),
        ("pbi_status", ctypes.c_uint32),
        ("pbi_xstatus", ctypes.c_uint32),
        ("pbi_pid", ctypes.c_uint32),
        ("pbi_ppid", ctypes.c_uint32),
        ("pbi_uid", ctypes.c_uint32),
        ("pbi_gid", ctypes.c_uint32),
        ("pbi_ruid", ctypes.c_uint32),
        ("pbi_rgid", ctypes.c_uint32),
        ("pbi_svuid", ctypes.c_uint32),
        ("pbi_svgid", ctypes.c_uint32),
        ("rfu_1", ctypes.c_uint32),
        ("pbi_comm", ctypes.c_char * 16),
        ("pbi_name", ctypes.c_char * 32),
        ("pbi_nfiles", ctypes.c_uint32),
        ("pbi_pgid", ctypes.c_uint32),
        ("pbi_pjobc", ctypes.c_uint32),
        ("e_tdev", ctypes.c_uint32),
        ("e_tpgid", ctypes.c_uint32),
        ("pbi_nice", ctypes.c_int32),
        ("pbi_start_tvsec", ctypes.c_uint64),
        ("pbi_start_tvusec", ctypes.c_uint64),
    ]


class ProcBsdshortinfo(ctypes.Structure):
    _fields_ = [
        ("pbsi_pid", ctypes.c_uint32),
        ("pbsi_ppid", ctypes.c_uint32),
        ("pbsi_pgid", ctypes.c_uint32),
        ("pbsi_status", ctypes.c_uint32),
        ("pbsi_comm", ctypes.c_char * 16),
        ("pbsi_flags", ctypes.c_uint32),
        ("pbsi_uid", ctypes.c_uint32),
        ("pbsi_gid", ctypes.c_uint32),
        ("pbsi_ruid", ctypes.c_uint32),
        ("pbsi_rgid", ctypes.c_uint32),
        ("pbsi_svuid", ctypes.c_uint32),
        ("pbsi_svgid", ctypes.c_uint32),
        ("pbsi_rfu", ctypes.c_uint32),
    ]


# sys/proc_info_private.h


class ProcUniqidentifierinfo(ctypes.Structure):
    _fields_ = [
        ("p_uuid", ctypes.c_uint8 * 16),
        ("p_uniqueid", ctypes.c_uint64),
        ("p_puniqueid", ctypes.c_uint64),
        ("p_idversion", ctypes.c_int32),
        ("p_orig_ppidversion", ctypes.c_int32),
        ("p_reserve2", ctypes.c_uint64),
        ("p_reserve3", ctypes.c_uint64),
    ]


# sys/resource.h


class Rusage(ctypes.Structure):
    _fields_ = [
        ("ru_utime", Timeval),
        ("ru_stime", Timeval),
        ("ru_maxrss", ctypes.c_int64),
        ("ru_ixrss", ctypes.c_int64),
        ("ru_idrss", ctypes.c_int64),
        ("ru_isrss", ctypes.c_int64),
        ("ru_minflt", ctypes.c_int64),
        ("ru_majflt", ctypes.c_int64),
        ("ru_nswap", ctypes.c_int64),
        ("ru_inblock", ctypes.c_int64),
        ("ru_oublock", ctypes.c_int64),
        ("ru_msgsnd", ctypes.c_int64),
        ("ru_msgrcv", ctypes.c_int64),
        ("ru_nsignals", ctypes.c_int64),
        ("ru_nvcsw", ctypes.c_int64),
        ("ru_nivcsw", ctypes.c_int64),
    ]


class Rlimit(ctypes.Structure):
    _fields_ = [
        ("rlim_cur", ctypes.c_uint64),
        ("rlim_max", ctypes.c_uint64),
    ]


# sys/socket.h


class Sockaddr(ctypes.Structure):
    sa_family: int

    _fields_ = [
        ("sa_len", ctypes.c_uint8),
        ("sa_family", ctypes.c_uint8),
        ("sa_data", ctypes.c_char * 14),
    ]


# sys/stat.h


class Stat(ctypes.Structure):
    _fields_ = [
        ("st_dev", ctypes.c_int32),
        ("st_ino", ctypes.c_uint64),
        ("st_mode", ctypes.c_uint16),
        ("st_nlink", ctypes.c_uint16),
        ("st_uid", ctypes.c_uint32),
        ("st_gid", ctypes.c_uint32),
        ("st_rdev", ctypes.c_int32),
        ("st_atimespec", Timespec),
        ("st_mtimespec", Timespec),
        ("st_ctimespec", Timespec),
        ("st_size", ctypes.c_int64),
        ("st_blocks", ctypes.c_int64),
        ("st_blksize", ctypes.c_int32),
        ("st_flags", ctypes.c_uint32),
        ("st_gen", ctypes.c_uint32),
        ("st_lspare", ctypes.c_int32),
        ("st_qspare", ctypes.c_int64 * 2),
    ]

    @classmethod
    def from_stat_result(cls, st: os.stat_result) -> "Stat":
        if sys.platform == "win32":
            block_size = 4096

            rdev = 0
            blocks = st.st_size // (block_size // 8) + 1
            blksize = block_size
        else:
            rdev = st.st_rdev
            blocks = st.st_blocks
            blksize = st.st_blksize

        if sys.platform == "darwin":
            flags = st.st_flags
        else:
            flags = 0

        return cls(
            st_dev=st.st_dev,
            st_ino=st.st_ino,
            st_mode=st.st_mode,
            st_nlink=st.st_nlink,
            st_uid=st.st_uid,
            st_gid=st.st_gid,
            st_rdev=rdev,
            st_atimespec=Timespec.from_time_ns(st.st_atime_ns),
            st_mtimespec=Timespec.from_time_ns(st.st_mtime_ns),
            st_ctimespec=Timespec.from_time_ns(st.st_ctime_ns),
            st_size=st.st_size,
            st_blocks=blocks,
            st_blksize=blksize,
            st_flags=flags,
        )

    @classmethod
    def from_device(cls, entry) -> "Stat":
        empty = Timespec.from_time_ns(0)

        return cls(
            st_dev=0,
            st_ino=0,
            st_mode=0x2000,
            st_nlink=0,
            st_uid=0,
            st_gid=0,
            st_rdev=0,
            st_atimespec=empty,
            st_mtimespec=empty,
            st_ctimespec=empty,
            st_size=0,
            st_blocks=0,
            st_blksize=0,
            st_flags=0,
        )


class Stat64(ctypes.Structure):
    _fields_ = [
        ("st_dev", ctypes.c_int32),
        ("st_mode", ctypes.c_uint16),
        ("st_nlink", ctypes.c_uint16),
        ("st_ino", ctypes.c_uint64),
        ("st_uid", ctypes.c_uint32),
        ("st_gid", ctypes.c_uint32),
        ("st_rdev", ctypes.c_int32),
        ("st_atimespec", Timespec),
        ("st_mtimespec", Timespec),
        ("st_ctimespec", Timespec),
        ("st_birthtimespec", Timespec),
        ("st_size", ctypes.c_int64),
        ("st_blocks", ctypes.c_int64),
        ("st_blksize", ctypes.c_int32),
        ("st_flags", ctypes.c_uint32),
        ("st_gen", ctypes.c_uint32),
        ("st_lspare", ctypes.c_int32),
        ("st_qspare", ctypes.c_int64 * 2),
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

        if sys.platform == "darwin":
            flags = st.st_flags
        else:
            flags = 0

        atime = Timespec.from_time_ns(st.st_atime_ns)
        mtime = Timespec.from_time_ns(st.st_mtime_ns)
        ctime = Timespec.from_time_ns(st.st_ctime_ns)

        if sys.platform == "darwin":
            birthtime = Timespec.from_time_ns(int(st.st_birthtime * 10**9))
        else:
            birthtime = Timespec.from_time_ns(st.st_ctime_ns)

        return cls(
            st_dev=st.st_dev,
            st_mode=st.st_mode,
            st_nlink=st.st_nlink,
            st_ino=st.st_ino,
            st_uid=st.st_uid,
            st_gid=st.st_gid,
            st_rdev=rdev,
            st_atimespec=atime,
            st_mtimespec=mtime,
            st_ctimespec=ctime,
            st_birthtimespec=birthtime,
            st_size=st.st_size,
            st_blocks=blocks,
            st_blksize=blksize,
            st_flags=flags,
        )

    @classmethod
    def from_device(cls, entry) -> "Stat64":
        empty = Timespec.from_time_ns(0)

        return cls(
            st_dev=0,
            st_mode=0x2000,
            st_nlink=0,
            st_ino=0,
            st_uid=0,
            st_gid=0,
            st_rdev=0,
            st_atimespec=empty,
            st_mtimespec=empty,
            st_ctimespec=empty,
            st_size=0,
            st_blocks=0,
            st_blksize=0,
            st_flags=0,
        )


# sys/mount.h


class Statfs64(ctypes.Structure):
    _fields_ = [
        ("f_bsize", ctypes.c_uint32),
        ("f_iosize", ctypes.c_int32),
        ("f_blocks", ctypes.c_uint64),
        ("f_bfree", ctypes.c_uint64),
        ("f_bavail", ctypes.c_uint64),
        ("f_files", ctypes.c_uint64),
        ("f_ffree", ctypes.c_uint64),
        ("f_fsid", Fsid),
        ("f_owner", ctypes.c_uint32),
        ("f_type", ctypes.c_uint32),
        ("f_flags", ctypes.c_uint32),
        ("f_fssubtype", ctypes.c_uint32),
        ("f_fstypename", ctypes.c_char * 16),
        ("f_mntonname", ctypes.c_char * 1024),
        ("f_mntfromname", ctypes.c_char * 1024),
        ("f_flags_ext", ctypes.c_uint32),
        ("f_reserved", ctypes.c_uint32 * 7),
    ]

    @classmethod
    def from_path(cls, emu, path: str) -> "Statfs64":
        dev = (1 << 24) | 7  # makedev(major=1, minor=7)
        fsid = Fsid(val=(dev, 24))

        blocks = 31218501
        bfree = blocks * 95 // 100
        reserve = blocks * 10 // 100
        bavail = bfree - reserve

        files = blocks * 40
        ffree = files * 99 // 100

        return cls(
            f_bsize=4096,
            f_iosize=1 << 20,
            f_blocks=blocks,
            f_bfree=bfree,
            f_bavail=bavail,
            f_files=files,
            f_ffree=ffree,
            f_fsid=fsid,
            f_owner=0,
            f_type=24,
            f_flags=(
                const.MNT_LOCAL
                | const.MNT_ROOTFS
                | const.MNT_DOVOLFS
                | const.MNT_JOURNALED
                | const.MNT_MULTILABEL
                | const.MNT_NOATIME
            ),
            f_fssubtype=0,
            f_fstypename=b"apfs",
            f_mntonname=b"/",
            f_mntfromname=b"com.apple.os.update-%s@/dev/disk0s1s1"
            % emu.ios_os.boot_hash.encode("utf-8"),
        )


# sys/statvfs.h


class Statvfs64(ctypes.Structure):
    _fields_ = [
        ("f_bsize", ctypes.c_uint64),
        ("f_frsize", ctypes.c_uint64),
        ("f_blocks", ctypes.c_uint32),
        ("f_bfree", ctypes.c_uint32),
        ("f_bavail", ctypes.c_uint32),
        ("f_files", ctypes.c_uint32),
        ("f_ffree", ctypes.c_uint32),
        ("f_favail", ctypes.c_uint32),
        ("f_fsid", ctypes.c_uint64),
        ("f_flag", ctypes.c_uint64),
        ("f_namemax", ctypes.c_uint64),
    ]


# sys/sysctl.h


class ExternProc(ctypes.Structure):
    _fields_ = [
        ("_pad0", ctypes.c_uint64 * 4),
        ("p_flag", ctypes.c_int32),
        ("p_stat", ctypes.c_char),
        ("_pad1", ctypes.c_char * 3),
        ("p_pid", ctypes.c_int32),
        ("p_oppid", ctypes.c_int32),
        ("_pad2", ctypes.c_char * 195),
        ("p_comm", ctypes.c_char * 17),
        ("_pad3", ctypes.c_char * 36),
    ]


class EProc(ctypes.Structure):
    _fields_ = [
        ("_pad0", ctypes.c_uint64 * 33),
        ("e_ppid", ctypes.c_int32),
        ("e_pgid", ctypes.c_int32),
        ("_pad1", ctypes.c_char * 80),
    ]


class KinfoProc(ctypes.Structure):
    _fields_ = [
        ("kp_proc", ExternProc),
        ("kp_eproc", EProc),
    ]


# sys/un.h


class SockaddrUn(ctypes.Structure):
    _fields_ = [
        ("sun_len", ctypes.c_uint8),
        ("sun_family", ctypes.c_uint8),
        ("sun_path", ctypes.c_char * 104),
    ]


# sys/utsname.h


class Utsname(ctypes.Structure):
    _fields_ = [
        ("sysname", ctypes.c_char * 256),
        ("nodename", ctypes.c_char * 256),
        ("release", ctypes.c_char * 256),
        ("version", ctypes.c_char * 256),
        ("machine", ctypes.c_char * 256),
    ]


# mach/arm/_structs.h


class Arm64ThreadState64(ctypes.Structure):
    _fields_ = [
        ("x", ctypes.c_uint64 * 29),
        ("fp", ctypes.c_uint64),
        ("lr", ctypes.c_uint64),
        ("sp", ctypes.c_uint64),
        ("pc", ctypes.c_uint64),
        ("cpsr", ctypes.c_uint32),
        ("__pad", ctypes.c_uint32),
    ]


# mach/clock_types.h


class MachTimespec(ctypes.Structure):
    _fields_ = [
        ("tv_sec", ctypes.c_uint32),
        ("tv_nsec", ctypes.c_int32),
    ]

    @classmethod
    def from_time_ns(cls, time_ns: int) -> "MachTimespec":
        return cls(
            tv_sec=time_ns // (10**9),
            tv_nsec=time_ns % (10**9),
        )


# mach/host_info.h


class HostBasicInfo(ctypes.Structure):
    _pack_ = 4
    _fields_ = [
        ("max_cpus", ctypes.c_int32),
        ("avail_cpus", ctypes.c_int32),
        ("memory_size", ctypes.c_uint32),
        ("cpu_type", ctypes.c_int32),
        ("cpu_subtype", ctypes.c_int32),
        ("cpu_threadtype", ctypes.c_int32),
        ("physical_cpu", ctypes.c_int32),
        ("physical_cpu_max", ctypes.c_int32),
        ("logical_cpu", ctypes.c_int32),
        ("logical_cpu_max", ctypes.c_int32),
        ("max_mem", ctypes.c_uint64),
    ]


class HostPreferredUserArch(ctypes.Structure):
    _fields_ = [
        ("cpu_type", ctypes.c_int32),
        ("cpu_subtype", ctypes.c_int32),
    ]


# mach/message.h


class MachMsgHeader(ctypes.Structure):
    _fields_ = [
        ("msgh_bits", ctypes.c_uint32),
        ("msgh_size", ctypes.c_uint32),
        ("msgh_remote_port", ctypes.c_uint32),
        ("msgh_local_port", ctypes.c_uint32),
        ("msgh_voucher_port", ctypes.c_uint32),
        ("msgh_id", ctypes.c_int32),
    ]


class MachMsgBody(ctypes.Structure):
    _fields_ = [
        ("msgh_descriptor_count", ctypes.c_uint32),
    ]


class MachMsgTypeDescriptor(ctypes.Structure):
    _fields_ = [
        ("pad1", ctypes.c_uint32),
        ("pad2", ctypes.c_uint32),
        ("pad3", ctypes.c_uint32, 24),
        ("type", ctypes.c_uint32, 8),
    ]


class MachMsgPortDescriptor(ctypes.Structure):
    _fields_ = [
        ("name", ctypes.c_uint32),
        ("pad1", ctypes.c_uint32),
        ("pad2", ctypes.c_uint16),
        ("disposition", ctypes.c_uint8),
        ("type", ctypes.c_uint8),
    ]


class MachMsgOolDescriptor(ctypes.Structure):
    _pack_ = 4
    _fields_ = [
        ("address", ctypes.c_uint64),
        ("deallocate", ctypes.c_uint8),
        ("copy", ctypes.c_uint8),
        ("pad1", ctypes.c_uint8),
        ("type", ctypes.c_uint8),
        ("size", ctypes.c_uint32),
    ]


class MachMsgOolPortsDescriptor(ctypes.Structure):
    _pack_ = 4
    _fields_ = [
        ("address", ctypes.c_uint64),
        ("deallocate", ctypes.c_uint8),
        ("copy", ctypes.c_uint8),
        ("disposition", ctypes.c_uint8),
        ("type", ctypes.c_uint8),
        ("count", ctypes.c_uint32),
    ]


class MachMsgGuardedPortDescriptor(ctypes.Structure):
    _pack_ = 4
    _fields_ = [
        ("context", ctypes.c_uint64),
        ("flags", ctypes.c_uint16),
        ("disposition", ctypes.c_uint8),
        ("type", ctypes.c_uint8),
        ("name", ctypes.c_uint32),
    ]


# mach/vm_region.h


class VmRegionBasicInfo64(ctypes.Structure):
    _pack_ = 4
    _fields_ = [
        ("protection", ctypes.c_int32),
        ("max_protection", ctypes.c_int32),
        ("inheritance", ctypes.c_uint32),
        ("shared", ctypes.c_int32),
        ("reserved", ctypes.c_int32),
        ("offset", ctypes.c_uint64),
        ("behavior", ctypes.c_int32),
        ("user_wired_count", ctypes.c_uint16),
    ]


# mach/vm_statistics.h


class VmStatistics(ctypes.Structure):
    _fields_ = [
        ("free_count", ctypes.c_uint32),
        ("active_count", ctypes.c_uint32),
        ("inactive_count", ctypes.c_uint32),
        ("wire_count", ctypes.c_uint32),
        ("zero_fill_count", ctypes.c_uint32),
        ("reactivations", ctypes.c_uint32),
        ("pageins", ctypes.c_uint32),
        ("pageouts", ctypes.c_uint32),
        ("faults", ctypes.c_uint32),
        ("cow_faults", ctypes.c_uint32),
        ("lookups", ctypes.c_uint32),
        ("hits", ctypes.c_uint32),
        ("purgeable_count", ctypes.c_uint32),
        ("purges", ctypes.c_uint32),
        ("speculative_count", ctypes.c_uint32),
    ]


class VmStatistics64(ctypes.Structure):
    _fields_ = [
        ("free_count", ctypes.c_uint32),
        ("active_count", ctypes.c_uint32),
        ("inactive_count", ctypes.c_uint32),
        ("wire_count", ctypes.c_uint32),
        ("zero_fill_count", ctypes.c_uint64),
        ("reactivations", ctypes.c_uint64),
        ("pageins", ctypes.c_uint64),
        ("pageouts", ctypes.c_uint64),
        ("faults", ctypes.c_uint64),
        ("cow_faults", ctypes.c_uint64),
        ("lookups", ctypes.c_uint64),
        ("hits", ctypes.c_uint64),
        ("purges", ctypes.c_uint64),
        ("purgeable_count", ctypes.c_uint32),
        ("speculative_count", ctypes.c_uint32),
        ("decompressions", ctypes.c_uint64),
        ("compressions", ctypes.c_uint64),
        ("swapins", ctypes.c_uint64),
        ("swapouts", ctypes.c_uint64),
        ("compressor_page_count", ctypes.c_uint32),
        ("throttled_count", ctypes.c_uint32),
        ("external_page_count", ctypes.c_uint32),
        ("internal_page_count", ctypes.c_uint32),
        ("total_uncompressed_pages_in_compressor", ctypes.c_uint64),
    ]


ios_structs = PosixStructs(
    stat=Stat,
    statfs=Statfs64,
    sockaddr=Sockaddr,
    sockaddr_in=SockaddrIn,
    flock=Flock,
    timeval=Timeval,
)

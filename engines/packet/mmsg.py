"""Thin ``sendmmsg(2)`` wrapper used by the high-throughput packet engine.

The wrapper pre-allocates the iovec/mmsghdr arrays once. Frames are copied into
a ring buffer by the builder; sending a batch is a single syscall with no Python
loops over individual packets.
"""

from __future__ import annotations

import ctypes
import ctypes.util
import errno as _errno
import socket
from typing import ClassVar

MSG_DONTWAIT = 0x40


class _IOVec(ctypes.Structure):
    _fields_ = [("base", ctypes.c_void_p), ("len", ctypes.c_size_t)]


class _MsgHdr(ctypes.Structure):
    _fields_ = [
        ("name", ctypes.c_void_p),
        ("namelen", ctypes.c_uint32),
        ("iov", ctypes.POINTER(_IOVec)),
        ("iovlen", ctypes.c_size_t),
        ("control", ctypes.c_void_p),
        ("controllen", ctypes.c_size_t),
        ("flags", ctypes.c_int),
    ]


class _MMsgHdr(ctypes.Structure):
    _fields_ = [("hdr", _MsgHdr), ("len", ctypes.c_uint32)]


class SendMMsg:
    _libc: ClassVar[ctypes.CDLL | None] = None

    def __init__(self, count: int) -> None:
        libc = self._load()
        self._sendmmsg = libc.sendmmsg
        self._sendmmsg.argtypes = [
            ctypes.c_int,
            ctypes.POINTER(_MMsgHdr),
            ctypes.c_uint,
            ctypes.c_int,
        ]
        self._sendmmsg.restype = ctypes.c_int
        self.count = count
        self._iovs = (_IOVec * count)()
        self._hdrs = (_MMsgHdr * count)()
        self._buffer: ctypes.Array[ctypes.c_char] | None = None
        for index in range(count):
            self._hdrs[index].hdr.iov = ctypes.pointer(self._iovs[index])
            self._hdrs[index].hdr.iovlen = 1

    @classmethod
    def available(cls) -> bool:
        try:
            cls._load()
            return True
        except OSError:
            return False

    @classmethod
    def _load(cls) -> ctypes.CDLL:
        if cls._libc is None:
            name = ctypes.util.find_library("c") or "libc.so.6"
            cls._libc = ctypes.CDLL(name, use_errno=True)
        return cls._libc

    def bind_buffer(self, buffer: ctypes.Array[ctypes.c_char], frame_len: int, window: int) -> None:
        """Point every message at consecutive frames in ``buffer``.

        ``window`` is the usable frame count; the last ``self.count`` frames are
        duplicated so any random start offset can send ``self.count`` frames
        without wrapping logic.
        """
        self._buffer = buffer
        base = ctypes.addressof(buffer)
        for index in range(self.count):
            self._iovs[index].base = base + (index % window) * frame_len
            self._iovs[index].len = frame_len

    def bind_single(self, buffer: ctypes.Array[ctypes.c_char], length: int) -> None:
        base = ctypes.addressof(buffer)
        for index in range(self.count):
            self._iovs[index].base = base
            self._iovs[index].len = length

    def send(self, fd: int, start: int, count: int) -> tuple[int, int]:
        """Send ``count`` messages starting at ``start``.

        Returns ``(sent, errno)``; errno is 0 on a clean batch.
        """
        if count > self.count:
            raise ValueError("batch larger than prepared mmsg array")
        result = self._sendmmsg(fd, ctypes.byref(self._hdrs[start]), count, MSG_DONTWAIT)
        if result < 0:
            return 0, ctypes.get_errno()
        return result, 0


def is_blocking_error(code: int) -> bool:
    return code in (socket.EAGAIN, socket.EWOULDBLOCK, _errno.ENOBUFS)

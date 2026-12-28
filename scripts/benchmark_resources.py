"""Individual process and process-tree measurements on Windows."""

import os


def process_usage(pid, descendants=True):
    if os.name != "nt":
        return None
    import ctypes
    from ctypes import wintypes

    class Entry(ctypes.Structure):
        _fields_ = [("size", wintypes.DWORD), ("usage", wintypes.DWORD), ("pid", wintypes.DWORD),
                    ("heap", ctypes.c_size_t), ("module", wintypes.DWORD), ("threads", wintypes.DWORD),
                    ("parent", wintypes.DWORD), ("priority", wintypes.LONG), ("flags", wintypes.DWORD),
                    ("name", wintypes.WCHAR * 260)]

    class Memory(ctypes.Structure):
        _fields_ = [("size", wintypes.DWORD), ("faults", wintypes.DWORD)] + [
            (name, ctypes.c_size_t) for name in ("peak", "rss", "a", "b", "c", "d", "e", "f")
        ]

    kernel = ctypes.windll.kernel32
    kernel.CreateToolhelp32Snapshot.restype = wintypes.HANDLE
    kernel.OpenProcess.restype = wintypes.HANDLE
    kernel.CloseHandle.argtypes = [wintypes.HANDLE]
    # Each sample defines its own ctypes structures, so use uncached function wrappers.
    first_process = kernel["Process32FirstW"]
    next_process = kernel["Process32NextW"]
    first_process.argtypes = next_process.argtypes = [wintypes.HANDLE, ctypes.POINTER(Entry)]
    call = ctypes.windll.psapi["GetProcessMemoryInfo"]
    call.argtypes = [wintypes.HANDLE, ctypes.POINTER(Memory), wintypes.DWORD]
    handle = kernel.CreateToolhelp32Snapshot(2, 0)
    if handle == ctypes.c_void_p(-1).value:
        return None
    rows = []
    try:
        entry = Entry()
        entry.size = ctypes.sizeof(entry)
        more = first_process(handle, ctypes.byref(entry))
        while more:
            rows.append((entry.pid, entry.parent))
            more = next_process(handle, ctypes.byref(entry))
    finally:
        kernel.CloseHandle(handle)
    family = {pid}
    while descendants:
        additional = {child for child, parent in rows if parent in family} - family
        if not additional:
            break
        family.update(additional)
    total = cpu_seconds = 0
    kernel.GetProcessTimes.argtypes = [wintypes.HANDLE] + [ctypes.POINTER(wintypes.FILETIME)] * 4
    for member in family:
        handle = kernel.OpenProcess(0x0410, False, member)
        if handle:
            try:
                memory = Memory()
                memory.size = ctypes.sizeof(memory)
                started, exited, system, user = (wintypes.FILETIME() for _ in range(4))
                if kernel.GetProcessTimes(handle, ctypes.byref(started), ctypes.byref(exited),
                                          ctypes.byref(system), ctypes.byref(user)):
                    cpu_seconds += sum((value.dwHighDateTime << 32) + value.dwLowDateTime
                                       for value in (system, user)) / 10**7
                if call(handle, ctypes.byref(memory), memory.size):
                    total += memory.rss
            finally:
                kernel.CloseHandle(handle)
    return dict(rss_mib=round(total / 1024**2, 1), cpu_seconds=round(cpu_seconds, 3)) if total else None


def tree_mib(pid):
    usage = process_usage(pid)
    return usage["rss_mib"] if usage else None


def system_memory():
    if os.name != "nt":
        return None
    import ctypes
    from ctypes import wintypes

    class Memory(ctypes.Structure):
        _fields_ = [("size", wintypes.DWORD), ("load", wintypes.DWORD)] + [
            (name, ctypes.c_uint64) for name in
            ("physical", "available", "commit", "available_commit", "virtual", "available_virtual", "extended")
        ]

    memory = Memory()
    memory.size = ctypes.sizeof(memory)
    if ctypes.windll.kernel32.GlobalMemoryStatusEx(ctypes.byref(memory)):
        return {name + "_mib": round(getattr(memory, name) / 1024**2, 1)
                for name in ("physical", "available", "commit", "available_commit")}
    return None

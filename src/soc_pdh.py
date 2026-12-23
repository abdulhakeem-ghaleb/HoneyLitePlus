"""Optional per-process PDH query. No service configuration changes."""
import ctypes as C
import threading
from contextlib import suppress

class Value(C.Structure):
    _fields_=[('status',C.c_ulong),('number',C.c_double)]
class Item(C.Structure):
    _fields_=[('name',C.c_wchar_p),('value',Value)]

class Query:
    def __init__(self):
        self.api=C.WinDLL('pdh')
        self.query=C.c_void_p()
        if self.api.PdhOpenQueryW(None,None,C.byref(self.query)):
            raise OSError('PDH')
        self.handles={}
        for name,path in {'host_disk_read_Bps':r'\PhysicalDisk(_Total)\Disk Read Bytes/sec',
            'host_disk_write_Bps':r'\PhysicalDisk(_Total)\Disk Write Bytes/sec',
            'host_rx_Bps':r'\Network Interface(*)\Bytes Received/sec',
            'host_tx_Bps':r'\Network Interface(*)\Bytes Sent/sec'}.items():
            h=C.c_void_p()
            if not self.api.PdhAddEnglishCounterW(self.query,path,None,C.byref(h)):
                self.handles[name]=h

    def read(self):
        result={}
        if self.api.PdhCollectQueryData(self.query):
            return result
        for name,h in self.handles.items():
            if 'disk' in name:
                value=Value()
                if not self.api.PdhGetFormattedCounterValue(h,0x200,None,C.byref(value)) and value.status in (0,1):
                    result[name]=value.number
            else:
                size,count=C.c_ulong(),C.c_ulong()
                self.api.PdhGetFormattedCounterArrayW(h,0x200,C.byref(size),C.byref(count),None)
                if not 0<size.value<=1048576:continue
                buf=C.create_string_buffer(size.value)
                if not self.api.PdhGetFormattedCounterArrayW(h,0x200,C.byref(size),C.byref(count),buf) and 0<count.value<=len(buf)//C.sizeof(Item):
                    items=(Item*count.value).from_buffer(buf)
                    if all(i.value.status in (0,1) for i in items):
                        result[name]=sum(i.value.number for i in items)
        return result

_lock=threading.Lock()
_query=None
def activity():
    global _query
    with _lock,suppress(OSError,AttributeError):
        if _query is None:
            _query=Query()
        return _query.read()
    return {}

"""Read-only OS counters. CPU is normalized by logical processors."""
import ctypes as C
import os,time,platform
from datetime import datetime,timezone
from pathlib import Path

def windows(pid):
    k=C.WinDLL('kernel32',use_last_error=True)
    u=C.c_ulonglong
    ptr=C.c_void_p
    k.OpenProcess.restype=ptr
    handle=ptr(k.OpenProcess(0x1000,False,pid))
    if not handle:
        raise OSError('Process unavailable')
    try:
        stamps=[u() for _ in range(4)]
        if not k.GetProcessTimes(handle,*map(C.byref,stamps)):
            raise OSError('Process times unavailable')
        values={'process_cpu_s':(stamps[2].value+stamps[3].value)/1e7,'birth':stamps[0].value}
        class Memory(C.Structure):
            _fields_=[('cb',C.c_ulong),('faults',C.c_ulong),('peak',C.c_size_t),('rss',C.c_size_t),('other',C.c_size_t*6)]
        mem=Memory()
        mem.cb=C.sizeof(mem)
        if C.WinDLL('psapi').GetProcessMemoryInfo(handle,C.byref(mem),mem.cb):
            values['working_set_MiB']=mem.rss/1048576
        io=(u*6)()
        if k.GetProcessIoCounters(handle,io):
            values.update(process_read_B=io[3],process_write_B=io[4])
    finally:
        k.CloseHandle(handle)
    ram=(u*8)()
    ram[0]=64
    if k.GlobalMemoryStatusEx(ram):
        values.update(host_ram_pct=100*(1-ram[2]/ram[1]),host_used_MiB=(ram[1]-ram[2])/1048576)
    ticks=[u() for _ in range(3)]
    if k.GetSystemTimes(*map(C.byref,ticks)):
        values.update(idle=ticks[0].value,total=ticks[1].value+ticks[2].value)
    k.GetTickCount64.restype=u
    values['uptime_s']=k.GetTickCount64()/1000
    from soc_pdh import activity
    values.update(activity())
    return values

def linux(pid):
    base=Path('/proc')/str(pid)
    fields=(base/'stat').read_text().rsplit(')',1)[1].split()
    ticks=list(map(int,Path('/proc/stat').open().readline().split()[1:9]))
    ram={s.split(':')[0]:int(s.split()[1]) for s in Path('/proc/meminfo').read_text().splitlines() if s.startswith(('MemTotal:','MemAvailable:'))}
    net=[list(map(int,s.split(':')[1].split())) for s in Path('/proc/net/dev').read_text().splitlines()[2:] if s.split(':')[0].strip()!='lo']
    return dict(birth=int(fields[19]),process_cpu_s=(int(fields[11])+int(fields[12]))/os.sysconf('SC_CLK_TCK'),
        rss_MiB=int(fields[21])*os.sysconf('SC_PAGE_SIZE')/1048576,total=sum(ticks),idle=ticks[3]+ticks[4],
        host_ram_pct=100*(1-ram['MemAvailable']/ram['MemTotal']),uptime_s=float(Path('/proc/uptime').read_text().split()[0]),
        host_rx_B=sum(x[0] for x in net),host_tx_B=sum(x[8] for x in net))

def sample(pid=None):
    pid=pid or os.getpid()
    result=(windows if os.name=='nt' else linux)(pid)
    result.update(utc=datetime.now(timezone.utc).isoformat(),clock=time.monotonic(),pid=pid)
    return result

def rates(a,b):
    if (a['pid'],a['birth'])!=(b['pid'],b['birth']):
        raise ValueError('Process changed')
    dt=b['clock']-a['clock']
    if dt<=0:
        raise ValueError('Non-positive interval')
    r={k:v for k,v in b.items() if k not in ('clock','total','idle','birth')}
    r['interval_s']=dt
    r['process_cpu_pct']=100*(b['process_cpu_s']-a['process_cpu_s'])/dt/(os.cpu_count() or 1)
    if 'total' in a and 'total' in b and b['total']>a['total']:
        r['host_cpu_pct']=100*(1-(b['idle']-a['idle'])/(b['total']-a['total']))
    for k in b:
        if k.endswith('_B') and k in a and b[k]>=a[k]:
            r[k+'ps']=(b[k]-a[k])/dt
    return r


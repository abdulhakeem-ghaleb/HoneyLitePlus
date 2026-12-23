"""Opt-in local health view. Samples stop when the window is destroyed."""
from collections import deque
from datetime import datetime,timezone
import os
from soc_counters import sample,rates
from soc_review import pane,render,background

LIMITS={'host_cpu_pct':90,'host_ram_pct':90,'queue_depth':100,'feed_age_s':30}
TABS=('Overview','Resources','Services','Components','Event processing','History','Benchmarks','Reports')

def attach(win,book,owner):
    boxes=[pane(book,t) for t in TABS]
    from tkinter import ttk
    from pathlib import Path
    import webbrowser
    charts=ttk.Frame(book)
    book.add(charts,text='Research Charts')
    ttk.Label(charts,text='Original HoneyLite vs HoneyLite+ V4').pack(pady=15)
    ttk.Label(charts,text='Exploratory GUI idle comparison - one repetition').pack(pady=8)
    root=Path(__file__).resolve().parent/'Research_Charts'
    ttk.Button(charts,text='CPU Comparison',command=lambda n='DEV05_GUI_CPU_Percent.svg': webbrowser.open((root/n).as_uri())).pack(fill='x',padx=30,pady=8)
    ttk.Button(charts,text='RAM Comparison',command=lambda n='DEV05_GUI_RAM_MiB.svg': webbrowser.open((root/n).as_uri())).pack(fill='x',padx=30,pady=8)
    ttk.Button(charts,text='Private Memory Comparison',command=lambda n='DEV05_GUI_Private_MiB.svg': webbrowser.open((root/n).as_uri())).pack(fill='x',padx=30,pady=8)
    win.samples=deque(maxlen=180)
    last=None
    previous_count=None
    def collect():
        background(win,sample,done)
    def done(current):
        nonlocal last,previous_count
        if current is None:
            for box in boxes:
                render(box,{'Status':'OFFLINE • last samples stale'})
            win.sections={'Status':{'Collection':'UNAVAILABLE / STALE'}}
            last=None
            win.after(5000,collect)
            return
        row=rates(last,current) if last else {k:v for k,v in current.items() if k not in ('birth','clock','idle','total')}
        count=len(owner.session_alerts)
        if last and count>=previous_count:
            row['session_cache_growth_per_s']=(count-previous_count)/row['interval_s']
        previous_count=count
        last=current
        row['queue_depth']=owner.https_queue.qsize()
        if owner.https_last_poll:
            row['feed_age_s']=(datetime.now(timezone.utc)-owner.https_last_poll).total_seconds()
        row.update(host=os.environ.get('COMPUTERNAME','local'),component='V4 shared GUI process / host_* = OS',source='OS counters + V4 cache',status='COLLECTED',freshness='UTC at collection')
        win.samples.append(row)
        warnings=[k for k,v in LIMITS.items() if row.get(k,-1)>v]
        feed='OFFLINE' if not owner.https_connected else ('STALE' if 'feed_age_s' in warnings else 'Connected at last receipt')
        sections=[
            {'Host':row['host'],'UTC':row['utc'],'CPU %':row.get('host_cpu_pct','Warming up'),'RAM %':row.get('host_ram_pct','N/A'),
             'Uptime s':row['uptime_s'],'IDS feed':feed,'Experimental warnings':', '.join(warnings) or 'No observed threshold exceedance'},
            {k:v for k,v in row.items() if k.startswith('host_')} | {'Disk / network rates':'N/A where absent'},
            {'Alerts API':feed,'Monitor child':'Running' if owner.proc and owner.proc.poll() is None else 'No active child observed',
             'Suricata / Nginx / MADAR / V2 availability':'NOT MEASURED','Drops / service errors':'N/A'},
            {k:v for k,v in row.items() if k.startswith(('process_','working_','rss','pid'))} | {'Scope':'Shared V4 process. No separate GUI/FIM attribution. I/O includes non-disk devices.'},
            {'Session cache growth / s':row.get('session_cache_growth_per_s','N/A'),'Pending API messages':row['queue_depth'],
             'Detection / correlation / HTTP latency':'NOT MEASURED','Correlation failures / capture drops':'N/A'},
            {s['utc']:'CPU % {}   RAM % {}   WS MiB {}'.format(*(round(s[k],2) if k in s else 'N/A' for k in ('host_cpu_pct','host_ram_pct','working_set_MiB'))) for s in reversed(win.samples)},
            {'Formal results':'NOT MEASURED','Gate':'Requires validated frozen lab build. Local samples are exploratory.', 'Exploratory results': 'COLLECTED', 'Original GUI CPU mean / peak': '1.029% / 23.837%', 'V4 GUI CPU mean / peak': '0.401% / 2.307%', 'Original GUI RAM mean / peak': '6.89 / 8.18 MiB', 'V4 GUI RAM mean / peak': '18.57 / 19.44 MiB', 'Original Bridge CPU mean / peak': '0.084% / 1.563%', 'V4 Bridge CPU mean / peak': '0.155% / 1.563%', 'Original Bridge RAM mean / peak': '6.89 / 8.10 MiB', 'V4 Bridge RAM mean / peak': '7.41 / 9.07 MiB', 'Ubuntu Suricata CPU / RSS mean': '1.77% / 57.76 MiB', 'Ubuntu Nginx master CPU / RSS mean': '0.00% / 6.37 MiB', 'Ubuntu Nginx worker CPU / RSS mean': '0.00% / 7.92 MiB each', 'Ubuntu Dashboard CPU / RSS mean': '16.97% / 22.16 MiB', 'Sample count': '60 per measured process', 'Sampling interval': 'Approximately 1 second', 'Comparison limitation': 'Different filtering scopes and non-simultaneous Original/V4 runs; exploratory only', 'Windows evidence': 'TestData/S01_Original_20261215T191216Z.csv; S02_20261215T183056Z.csv; S02_Bridge_20261215T183444Z.csv', 'Ubuntu evidence': 'Windows 11 archive: Development_05/S02_Ubuntu_20261215_213753.txt'},
            {'Export':'CSV / JSON includes current sections and bounded samples. Local OS access applies.','Retention':'180 samples in memory, 5 s between collections','Experimental thresholds':str(LIMITS)}]
        sections[TABS.index('Benchmarks')].update({'Latest comparison date': '2026-12-23', 'Latest comparison scope': 'Basic GUI idle only; monitoring disabled', 'Latest sample count': '120 per version / 60 seconds', 'Latest repetitions': 1, 'Latest scientific status': 'Exploratory only', 'Latest evidence SHA-256': '8091e2b1992bd600d7c2049bf65a643dbaf796892b5952b680e08f2ec461dfa9', 'Latest CPU_Percent': 'Original=0.012913 | Plus V4=0.012748 | Relative change=-1.2777%', 'Latest RAM_MiB': 'Original=3.592950 | Plus V4=3.774267 | Relative change=+5.0465%', 'Latest Private_MiB': 'Original=16.590000 | Plus V4=16.591117 | Relative change=+0.0067%'})
        win.sections=dict(zip(TABS,sections))
        for box,items in zip(boxes,sections):
            pos=box.yview()[0]
            render(box,items)
            box.yview_moveto(pos)
        win.after(5000,collect)
    collect()



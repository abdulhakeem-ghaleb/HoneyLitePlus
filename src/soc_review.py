"""Bounded, read-only evidence projections for V4."""
import csv, hashlib, http.client, json, queue, re, threading
from datetime import datetime, timezone
from pathlib import Path
import tkinter as tk
from tkinter import ttk, filedialog, messagebox
from tkinter.scrolledtext import ScrolledText
from soc_contracts import safe_ip, safe_numeric_id, safe_time, snapshot_alerts

PIN='823107abe87878e634c2bc55b3edcf0d1253d2f13aaf8ffc485876c0514086d8'
BG='#0b1420'
def evaluation():
    with Path(__file__).with_name('soc_evaluation_20261223.json').open('rb') as f:
        data=f.read(65537)
    if len(data)>65536 or hashlib.sha256(data).hexdigest()!=PIN:
        raise ValueError('Bundle integrity')
    obj=json.loads(data)
    return {'VERIFIED • archived evaluation':obj['metrics'],'Evidence SHA-256':obj['sources']}

def fetch():
    conn=http.client.HTTPConnection('127.0.0.1',18765,timeout=3)
    try:
        conn.request('GET','/api/correlation')
        res=conn.getresponse()
        if res.status!=200:
            raise ValueError('Offline')
        raw=res.read(1048577)
        if len(raw)>1048576:
            raise ValueError('Limit')
        return validate(json.loads(raw))
    finally:
        conn.close()

def validate(data):
    rows=data['results']
    if str(data['version'])!='2' or not isinstance(rows,list) or len(rows)>2000 or not all(isinstance(r,dict) for r in rows):
        raise ValueError('Invalid V2')
    return rows

def link(alert, rows):
    if rows is None:
        return 'UNAVAILABLE',{}
    if None in (alert.flow_id,alert.tx_id,alert.observed_at_utc):
        return 'UNLINKED',{}
    matches=[r for r in rows if (safe_numeric_id(r.get('flow_id')),safe_numeric_id(r.get('tx_id')))==(alert.flow_id,alert.tx_id)]
    if len(matches)!=1:
        return ('AMBIGUOUS' if matches else 'UNLINKED'),{}
    r=matches[0]
    rid=r.get('request_id')
    alerts=r.get('alerts')
    if (not isinstance(rid,str) or not re.fullmatch('[a-fA-F0-9]{32}',rid)
        or sum(x.get('request_id')==rid for x in rows)!=1
        or r.get('state') not in ('CORRELATED','DETECTED')
        or not isinstance(alerts,list) or len(alerts)>500):
        return 'AMBIGUOUS',{}
    hits=[a for a in alerts if isinstance(a,dict) and safe_numeric_id(a.get('sid'))==str(alert.sid)
          and safe_time(a.get('timestamp'))==alert.observed_at_utc]
    if len(hits)!=1:
        return 'AMBIGUOUS',{}
    events=r.get('application_events')
    times=[safe_time(e.get('recorded_at')) for e in events[:50] if isinstance(e,dict) and e.get('request_id')==rid] if isinstance(events,list) else []
    status=r.get('http_status')
    if isinstance(status,str) and re.fullmatch('[0-9]{3}',status):
        status=int(status)
    linked=[e for e in events[:50] if isinstance(e,dict) and e.get('request_id')==rid] if isinstance(events,list) else []
    reported_rows=', '.join(str(e['disclosed_rows']) if type(e.get('disclosed_rows')) is int and e['disclosed_rows']>=0 else 'UNAVAILABLE' for e in linked) or 'UNAVAILABLE'
    entities=', '.join(e['affected_entity'] if isinstance(e.get('affected_entity'),str) and len(e['affected_entity'])<=128 else 'UNAVAILABLE' for e in linked) or 'UNAVAILABLE'
    kinds=', '.join(e['kind'] if isinstance(e.get('kind'),str) and len(e['kind'])<=128 else 'UNAVAILABLE' for e in linked) or 'UNAVAILABLE'
    client=safe_ip(r.get('client_ip'))
    return 'CORRELATED',{'Request ID':rid,'Verified client':client or 'UNAVAILABLE',
        'HTTP status':status if type(status)==int and 100<=status<=599 else 'N/A',
        'MADAR linked event times':', '.join(sorted(filter(None,times))) or 'UNAVAILABLE',
        'Application outcome':r.get('app_impact') if r.get('app_impact') in ('CONFIRMED','UNKNOWN','UNCONFIRMED') else 'UNAVAILABLE',
        'Reported disclosed rows':reported_rows,
        'Affected entity (reported)':entities,
        'Application event kind':kinds,
        'Rule action':hits[0].get('action') if hits[0].get('action') in ('allowed','blocked') else 'UNKNOWN'}

def selected_evidence(alert, rows, received, failed):
    age=(datetime.now(timezone.utc)-received).total_seconds() if received else None
    stale=age is not None and (failed or age>30 or age<0)
    state,extra=link(alert,rows if not stale else None) if alert else ('UNAVAILABLE',{})
    if stale:
        state='STALE'
        extra={}
    return state,extra

def background(widget,work,done):
    q=queue.Queue(1)
    def run():
        try:
            result=work()
        except Exception:
            result=None
        q.put(result)
    def poll():
        try:
            result=q.get_nowait()
        except queue.Empty:
            widget.after(80,poll)
            return
        done(result)
    threading.Thread(target=run,daemon=True).start()
    widget.after(80,poll)

def write(path,sections):
    with open(path,'x',encoding='utf-8-sig',newline='') as f:
        if str(path).lower().endswith('.csv'):
            writer=csv.writer(f)
            writer.writerow(('section','field','value'))
            for section,items in sections.items():
                for k,v in items.items():
                    writer.writerow([("'"+str(x)) if str(x).lstrip().startswith(('=','+','-','@')) else x for x in (section,k,v)])
        else:
            json.dump(sections,f,ensure_ascii=False,indent=2)

def export(widget,get):
    path=filedialog.asksaveasfilename(parent=widget,defaultextension='.json',filetypes=[('Report','*.json'),('CSV','*.csv')])
    if path:
        snapshot=get()
        background(widget,lambda: (write(path,snapshot),True)[1],
                   lambda ok:messagebox.showinfo('Report','Saved' if ok else 'Export failed. Choose a new writable file.',parent=widget))

def pane(book,title):
    frame=tk.Frame(book,bg=BG)
    book.add(frame,text=title)
    box=ScrolledText(frame,bg=BG,fg='#dfedf7',font=('Consolas',11),wrap='word',padx=16,pady=14,relief='flat')
    box.pack(fill='both',expand=True)
    render(box,{'Status':'Loading…'})
    return box

def render(box,items):
    box.configure(state='normal')
    box.delete('1.0','end')
    box.tag_configure('key',foreground='#38d6a0',font=('Segoe UI',10,'bold'))
    for key,value in items.items():
        box.insert('end',str(key)+'\n','key')
        box.insert('end',str(value)+'\n\n')
    box.configure(state='disabled')

def health_report(win):
    result=dict(win.sections)
    for row in getattr(win,'samples',()):
        result['Sample '+row['utc']]=row
    return result

def center(owner,health=False):
    key='_health' if health else '_evaluation'
    win=getattr(owner,key,None)
    if win and win.winfo_exists():
        win.deiconify()
        win.lift()
        return win
    win=tk.Toplevel(owner.root)
    setattr(owner,key,win)
    title='System Health & Performance' if health else 'Security Evaluation Center'
    win.title('HoneyLite+ | '+title)
    win.geometry('1000x620')
    win.configure(bg=BG)
    head=tk.Frame(win,bg=BG)
    head.pack(fill='x',padx=14,pady=12)
    tk.Label(head,text=title,fg='#38d6a0',bg=BG,font=('Segoe UI',16,'bold')).pack(side='left')
    book=ttk.Notebook(win)
    book.pack(fill='both',expand=True,padx=14,pady=8)
    win.sections={'Status':{'Data':'Loading'}}
    ttk.Button(head,text='Export CSV / JSON',command=lambda:export(win,lambda:health_report(win) if health else win.sections)).pack(side='right')
    if health:
        from soc_health import attach
        attach(win,book,owner)
    else:
        boxes=[pane(book,t) for t in ('Performance & confusion matrix','Evidence sources')]
        def ready(data):
            win.sections=data or {'Evaluation':{'Status':'UNAVAILABLE • integrity or read failure'}}
            for box,items in zip(boxes,win.sections.values()):
                render(box,items)
            if not data:
                render(boxes[1],{'Status':'UNAVAILABLE'})
        background(win,evaluation,ready)
    return win

def setup(win,tabs,evaluation_frame):
    win.scope_stats={}
    win.v2=None
    win.received=None
    win.failed=False
    win.bundle={}
    win.pages={name:pane(tabs,name) for name in ('Overview','Sources','Evidence & impact','Timeline')}
    bar=tk.Frame(evaluation_frame,bg=BG)
    bar.pack(fill='x')
    ttk.Button(bar,text='Evaluation Center',command=lambda:center(win.owner)).pack(side='left')
    ttk.Button(bar,text='Export investigation',command=lambda:export(win,lambda:report(win))).pack(side='right')
    inner=ttk.Notebook(evaluation_frame)
    inner.pack(fill='both',expand=True)
    box=pane(inner,'Research • separate from live alerts')
    def ready(data):
        win.bundle=data or {'Evaluation':{'Status':'UNAVAILABLE'}}
        render(box,next(iter(win.bundle.values())))
    background(win,evaluation,ready)
    def refresh():
        btn.configure(state='disabled',text='Loading…')
        def done(rows):
            win.failed=rows is None
            if rows is not None:
                win.v2=rows
                win.received=datetime.now(timezone.utc)
            update(win)
            win.after(5000,lambda:btn.configure(state='normal',text='Load V2'))
        background(win,fetch,done)
    btn=ttk.Button(bar,text='Load V2',command=refresh)
    btn.pack(side='left')
    def tick():
        if win.winfo_viewable():
            update(win)
        win.after(10000,tick)
    win.after(10000,tick)

def report(win):
    rows=list(win._rows.values())
    selection=win.tree.selection()
    a=win._rows.get(selection[0]) if selection else None
    same=[x for x in rows if a and x.observed_source==a.observed_source and a.observed_source]
    times=sorted(x.observed_at_utc for x in rows if x.observed_at_utc)
    state,extra=selected_evidence(a,win.v2,win.received,win.failed)
    info={'Category':win.category,'Displayed':len(rows),'First UTC':times[0] if times else 'N/A','Last UTC':times[-1] if times else 'N/A','Distinct incidents':'NOT MEASURED'}
    for scope in ('SESSION','HISTORY'):
        snap=win.scope_stats[scope]
        info[scope+' • latest 5000 cache entries']=snap.available
        info['Feed at manual refresh']=snap.freshness
        info['Last receipt UTC']=snap.last_poll_utc or 'UNAVAILABLE'
        if snap.last_poll_utc and (datetime.now(timezone.utc)-datetime.fromisoformat(snap.last_poll_utc)).total_seconds()>30:
            info['Feed at manual refresh']='STALE • refresh snapshot'
    source={'Observed IP (possible proxy)':a.observed_source if a else None,'Verified client':extra.get('Verified client','UNAVAILABLE'),'Destination':a.observed_destination if a else None,'Protocol / ports':'UNAVAILABLE','Displayed source events':len(same)}
    impact={'Association':state,'V2 receipt UTC':win.received.isoformat() if win.received else 'UNAVAILABLE','V2 connection':'OFFLINE' if win.failed else 'Snapshot only',
            'SID':a.sid if a else None,'Flow':a.flow_id if a else None,'Transaction':a.tx_id if a else None,
            'Evidence':'Desktop IDS rule match / possible attempt' if a else 'UNAVAILABLE',
            'Blocked request / independent impact':'UNCONFIRMED',**extra}
    timeline={'Client / Nginx timestamps':'UNAVAILABLE','Suricata UTC':a.observed_at_utc if a else None,
              'MADAR UTC':extra.get('MADAR linked event times','UNAVAILABLE'),'Correlation event UTC':'UNAVAILABLE',
              'Source observations UTC • latest 100':'\n'.join(sorted(x.observed_at_utc for x in same if x.observed_at_utc)[-100:]) or 'UNAVAILABLE'}
    return {'Overview':info,'Sources':source,'Evidence & impact':impact,'Timeline':timeline,**win.bundle}

def update(win):
    data=report(win)
    for key,box in win.pages.items():
        pos=box.yview()[0]
        render(box,{k:'N/A' if v is None else v for k,v in data[key].items()})
        box.yview_moveto(pos)


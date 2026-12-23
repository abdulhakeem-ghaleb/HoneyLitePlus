"""Stage 1: reusable read-only desktop investigation, no new network requests."""
import tkinter as tk
from tkinter import ttk
from soc_contracts import TITLES, snapshot_alerts

BG, PANEL, TEXT, MUTED, GREEN, GOLD = '#0b1420', '#162334', '#e5edf6', '#a7b9ca', '#38d6a0', '#f0c66a'
INTEL = {
    'SQLI': ('Attempts to influence database queries. Potential risk: unauthorized access or changes to data.', 'Review parameterized queries and database access controls.'),
    'XSS': ('Attempts to introduce untrusted content into web pages. Potential risk: unsafe execution in a browser.', 'Review output encoding and content security policy.'),
    'TRAVERSAL': ('Attempts to access files outside permitted paths. Potential risk: unauthorized file disclosure.', 'Review path validation and file access controls.'),
}


def open_investigation(owner, category):
    if category not in TITLES:
        raise ValueError('Unknown threat category')
    existing = getattr(owner, '_soc_investigation_window', None)
    if existing is not None and existing.winfo_exists():
        existing.set_category(category)
        existing.deiconify()
        existing.lift()
        return existing
    window = InvestigationWindow(owner, category)
    owner._soc_investigation_window = window
    return window


class InvestigationWindow(tk.Toplevel):
    def __init__(self, owner, category):
        super().__init__(owner.root)
        self.owner = owner
        self.category = category
        self.title('HoneyLite+ | Threat Investigation')
        self.configure(bg=BG)
        self.geometry(f'{min(1050, self.winfo_screenwidth()-50)}x{min(680, self.winfo_screenheight()-100)}')
        self.minsize(720, 500)
        self.scope = tk.StringVar(self, 'SESSION')
        self.source_filter = tk.StringVar(self, '')
        self.heading = self.label(self, '', 19, GREEN, True)
        self.heading.pack(anchor='w', padx=18, pady=(16, 2))
        self.label(self, 'THREAT INVESTIGATION  /  READ-ONLY EVIDENCE', 10, MUTED).pack(anchor='w', padx=18)
        self.summary = self.label(self, '', 10, TEXT, wraplength=800)
        self.summary.pack(fill='x', padx=18, pady=(10, 8))
        self.summary.bind('<Configure>', lambda e: self.summary.configure(wraplength=max(200, e.width-8)))
        bar = tk.Frame(self, bg=BG)
        bar.pack(fill='x', padx=18, pady=5)
        self.label(bar, 'Scope', 10, MUTED).pack(side='left')
        scope = ttk.Combobox(bar, textvariable=self.scope, values=('SESSION', 'HISTORY'), state='readonly', width=10)
        scope.pack(side='left', padx=6)
        scope.bind('<<ComboboxSelected>>', lambda _: self.refresh())
        self.label(bar, 'Observed source IP', 10, MUTED).pack(side='left', padx=(12, 4))
        entry = ttk.Entry(bar, textvariable=self.source_filter, width=22)
        entry.pack(side='left')
        entry.bind('<Return>', lambda _: self.refresh())
        ttk.Button(bar, text='Refresh / filter', command=self.refresh).pack(side='left', padx=6)
        ttk.Button(bar, text='Clear IP', command=self.clear_filter).pack(side='left')
        self.status = self.label(self, '', 10, GOLD, wraplength=850)
        self.status.pack(fill='x', padx=18, pady=5)
        self.status.bind('<Configure>', lambda e: self.status.configure(wraplength=max(200, e.width-8)))
        tabs = ttk.Notebook(self)
        tabs.pack(fill='both', expand=True, padx=18, pady=(4, 16))
        events = tk.Frame(tabs, bg=PANEL)
        evaluation = tk.Frame(tabs, bg=PANEL)
        tabs.add(events, text='Observed alerts')
        tabs.add(evaluation, text='Detection evaluation')
        table_frame = tk.Frame(events, bg=PANEL)
        table_frame.pack(fill='both', expand=True, padx=10, pady=10)
        cols = ('time', 'source', 'destination', 'sid')
        self.tree = ttk.Treeview(table_frame, columns=cols, show='headings', selectmode='browse', height=7)
        for col, title, width in zip(cols, ('UTC timestamp', 'Observed source', 'Observed destination', 'SID'), (260, 160, 160, 90)):
            self.tree.heading(col, text=title)
            self.tree.column(col, width=width, minwidth=75, stretch=True)
        scroll = ttk.Scrollbar(table_frame, orient='vertical', command=self.tree.yview)
        self.tree.configure(yscrollcommand=scroll.set)
        self.tree.pack(side='left', fill='both', expand=True)
        scroll.pack(side='right', fill='y')
        self.tree.bind('<<TreeviewSelect>>', self.show_detail)
        self.detail = tk.Text(events, height=8, bg=BG, fg=TEXT, relief='flat', font=('Consolas', 10), wrap='word', padx=10, pady=8)
        self.detail.pack(fill='x', padx=10, pady=(0, 10))
        self.detail.configure(state='disabled')
        import soc_review
        soc_review.setup(self, tabs, evaluation)
        self._rows = {}
        self.protocol('WM_DELETE_WINDOW', self.close)
        self.set_category(category)

    @staticmethod
    def label(parent, text, size, fg, bold=False, bg=BG, **kw):
        return tk.Label(parent, text=text, font=('Segoe UI', size, 'bold' if bold else 'normal'), fg=fg, bg=bg, anchor='w', justify='left', **kw)

    def set_category(self, category):
        self.category = category
        self.source_filter.set('')
        self.heading.configure(text=TITLES[category])
        self.summary.configure(text=INTEL[category][0]+'\nDefensive action: '+INTEL[category][1])
        self.refresh()

    def clear_filter(self):
        self.source_filter.set('')
        self.refresh()

    def refresh(self):
        self.scope_stats = {k: snapshot_alerts(self.owner, self.category, k) for k in ('SESSION','HISTORY')}
        snap = self.scope_stats[self.scope.get()]
        prior = self._rows.get(self.tree.selection()[0]) if self.tree.selection() else None
        ip = self.source_filter.get().strip()
        children = self.tree.get_children()
        if children:
            self.tree.delete(*children)
        self._rows.clear()
        matching = [r for r in snap.records if not ip or r.observed_source == ip]
        keep = None
        for i, r in enumerate(matching):
            row = str(i)
            self._rows[row] = r
            self.tree.insert('', 'end', iid=row, values=(r.observed_at_utc or 'UNKNOWN', r.observed_source or 'UNKNOWN', r.observed_destination or 'UNKNOWN', r.sid))
            if keep is None and prior is not None and r == prior:
                keep = row
        scope_note = 'session records' if snap.scope == 'SESSION' else 'retained historical records (excludes current session list)'
        self.status.configure(text=f'{snap.freshness} | Last desktop API receipt: {snap.last_poll_utc or "UNKNOWN"}\nShowing {len(matching)} of {snap.available} available {scope_note}. Desktop cache only; not full IDS history. Latest 5000 cache entries, limit 1000 rows; rejected records: {snap.rejected}.' + (' Snapshot truncated; IP filter applies to displayed subset.' if snap.truncated else ''))
        if self._rows:
            self.tree.selection_set(keep if keep is not None else '0')
            self.show_detail()
        else:
            self.set_detail('No matching records in this desktop snapshot. This is not proof of absence of attacks.')

            self.refresh_pages()

    def refresh_pages(self):
        import soc_review
        soc_review.update(self)

    def set_detail(self, text):
        self.detail.configure(state='normal')
        self.detail.delete('1.0', 'end')
        self.detail.insert('1.0', text)
        self.detail.configure(state='disabled')

    def show_detail(self, _=None):
        sel = self.tree.selection()
        r = self._rows.get(sel[0]) if sel else None
        if r is None:
            return
        self.refresh_pages()
        import soc_review
        state, evidence = soc_review.selected_evidence(r, self.v2, self.received, self.failed)
        self.set_detail(f'SID: {r.sid} | UTC: {r.observed_at_utc or "UNKNOWN"}\nObserved source: {r.observed_source or "UNKNOWN"} | Destination: {r.observed_destination or "UNKNOWN"}\nVerified client: {evidence.get("Verified client", "UNAVAILABLE")} | Request ID: {evidence.get("Request ID", "UNAVAILABLE")}\nCorrelation: {state} | HTTP status: {evidence.get("HTTP status", "UNAVAILABLE")} | Rule action: {evidence.get("Rule action", "UNAVAILABLE")}\nFlow ID: {r.flow_id or "UNKNOWN"} | Transaction ID: {r.tx_id or "UNKNOWN"}\nDesktop record / V2 evidence only\nSource: {r.provenance}\nAn IDS alert is not proof of successful exploitation.')

    def close(self):
        self.owner._soc_investigation_window = None
        self.destroy()

"""HoneyLite Presentation Dashboard.

Runs the user's original Honeypot5_Plus_v4.py as a child process and displays its
existing console messages in a graphical dashboard. The detection logic is
NOT reimplemented or altered here. Python 3.12 + standard-library Tkinter.
"""

from __future__ import annotations

import csv
import datetime as dt
import os
from pathlib import Path
import queue
import re
import subprocess
import sys
import threading
import tkinter as tk
from tkinter import filedialog, messagebox, ttk

BASE = Path(__file__).resolve().parent
SCRIPT = BASE / 'Honeypot5_Plus_v4.py'
BRIDGE = BASE / 'HoneyLite_Bridge_v4.py'
STOP_FILE = BASE / '.honeylite_gui_stop_v4'
LOGO = BASE / 'HoneyLite_Logo.png'
PYTHON = Path(sys.executable)

BG = '#090F1E'
PANEL = '#121C2E'
PANEL2 = '#162238'
PANEL3 = '#1B2B41'
STROKE = '#27374D'
TEXT = '#EFF5F8'
MUTED = '#8FA1B7'
GOLD = '#F4BB56'
CYAN = '#3ADAD1'
GREEN = '#4CDD9A'
RED = '#FF7280'
BLUE = '#80AFFF'


class Dashboard:
    def __init__(self, root: tk.Tk):
        self.root = root
        self.root.title('HoneyLite | Security Operations Dashboard')
        self.root.configure(bg=BG)
        self.root.geometry('1370x850')
        self.root.minsize(1090, 750)

        self.proc: subprocess.Popen | None = None
        self.events: list[dict[str, str]] = []
        self.raw: list[str] = []
        self.channel = queue.Queue()
        self.stats = {'ICMP': 0, 'TCP': 0, 'FILE': 0, 'ALERT': 0}
        self.counter_labels: dict[str, tk.Label] = {}
        self.file_count = 0
        self.updating = True
        self.stop_deadline: dt.datetime | None = None
        self.logo_image = None
        self.build()
        self.root.protocol('WM_DELETE_WINDOW', self.on_close)
        self.root.after(100, self.poll)
        self.root.after(1000, self.tick)

    def label(self, parent, text, size=11, color=TEXT, bold=False, **kwargs):
        return tk.Label(parent, text=text, fg=color, bg=parent.cget('bg'),
                        font=('Segoe UI', size, 'bold' if bold else 'normal'), **kwargs)

    def action(self, parent, text, command, bg, fg=BG):
        b = tk.Button(parent, text=text, command=command, bg=bg, fg=fg,
                      activebackground=bg, activeforeground=fg,
                      relief='flat', bd=0, cursor='hand2',
                      font=('Segoe UI', 11, 'bold'), padx=18, pady=13)
        b.pack(fill='x', pady=(0, 10))
        return b

    def panel(self, parent, bg=PANEL):
        return tk.Frame(parent, bg=bg, highlightbackground=STROKE,
                        highlightthickness=1)

    def build(self):
        self.sidebar = tk.Frame(self.root, bg=PANEL, width=260,
                                highlightthickness=1, highlightbackground=STROKE)
        self.sidebar.pack(side='left', fill='y')
        self.sidebar.pack_propagate(False)

        brand = tk.Frame(self.sidebar, bg=PANEL)
        brand.pack(fill='x', padx=25, pady=(22, 2))
        if LOGO.exists():
            try:
                self.logo_image = tk.PhotoImage(file=str(LOGO)).subsample(6, 6)
                self.root.iconphoto(True, self.logo_image)
                tk.Label(brand, image=self.logo_image, bg=PANEL).pack(anchor='w')
            except tk.TclError:
                self.label(brand, '⬡', 37, GOLD).pack(anchor='w')
        else:
            self.label(brand, '⬡', 37, GOLD).pack(anchor='w')
        self.label(brand, 'HoneyLite', 25, TEXT, True).pack(anchor='w', pady=(1, 0))
        self.label(brand, 'SECURITY MONITOR  •  ORIGINAL', 9, GOLD, True).pack(anchor='w')
        tk.Frame(self.sidebar, bg=STROKE, height=1).pack(fill='x', padx=23, pady=23)

        self.label(self.sidebar, 'DASHBOARD', 13, TEXT, True).pack(anchor='e', padx=23)
        self.label(self.sidebar, 'Filtered lab sensor', 10, MUTED).pack(anchor='e', padx=23, pady=(4, 20))

        controls = tk.Frame(self.sidebar, bg=PANEL)
        controls.pack(fill='x', padx=22)
        self.start_btn = self.action(controls, '▶   START MONITORING', self.start, GOLD)
        self.stop_btn = self.action(controls, '■   STOP & GET REPORT', self.stop, PANEL3, TEXT)
        self.stop_btn.config(state='disabled')
        self.action(controls, '↓   EXPORT RAW REPORT', self.save_txt, PANEL3, TEXT)
        self.action(controls, '▤   EXPORT EVENTS CSV', self.save_csv, PANEL3, TEXT)

        tk.Frame(self.sidebar, bg=STROKE, height=1).pack(fill='x', padx=23, pady=16)
        self.label(self.sidebar, 'LAB ENVIRONMENT', 12, TEXT, True).pack(anchor='e', padx=23)
        for title, detail in [
            ('WINDOWS 10 / HONEYLITE', '192.168.20.133'),
            ('KALI LINUX / TESTER', '192.168.20.129'),
            ('NETWORK MODE', 'VMware Host-only')]:
            box = tk.Frame(self.sidebar, bg=PANEL)
            box.pack(fill='x', padx=23, pady=(12, 0))
            self.label(box, title, 9, MUTED, True).pack(anchor='w')
            self.label(box, detail, 11, CYAN if '192.' in detail else TEXT, True).pack(anchor='w')

        side_bottom = tk.Frame(self.sidebar, bg=PANEL)
        side_bottom.pack(side='bottom', fill='x', padx=22, pady=24)
        tk.Frame(side_bottom, bg=STROKE, height=1).pack(fill='x', pady=(0, 15))
        self.label(side_bottom, 'PRESENTATION INTERFACE', 9, GOLD, True).pack(anchor='w')
        self.label(side_bottom, 'Visual interface only. The original\nresearch engine is preserved.', 9, MUTED, justify='left').pack(anchor='w', pady=(5, 0))

        main = tk.Frame(self.root, bg=BG)
        main.pack(side='right', fill='both', expand=True, padx=24, pady=21)

        header = tk.Frame(main, bg=BG)
        header.pack(fill='x', pady=(0, 19))
        titles = tk.Frame(header, bg=BG)
        titles.pack(side='left')
        self.label(titles, 'HONEY LITE  /  LIVE OVERVIEW', 10, GOLD, True).pack(anchor='w')
        self.label(titles, 'Security Operations Center', 23, TEXT, True).pack(anchor='w', pady=(4, 1))
        self.label(titles, 'Network Monitoring  •  File Integrity  •  Event Reporting', 10, MUTED).pack(anchor='w')
        live = tk.Frame(header, bg=PANEL2, highlightbackground=STROKE, highlightthickness=1)
        live.pack(side='right', anchor='n', pady=7)
        self.status_dot = self.label(live, '●', 15, MUTED)
        self.status_dot.pack(side='left', padx=(13, 5), pady=12)
        self.status_label = self.label(live, 'READY TO START', 11, TEXT, True)
        self.status_label.pack(side='left', padx=(2, 15))

        metric_row = tk.Frame(main, bg=BG)
        metric_row.pack(fill='x', pady=(0, 20))
        for index, (key, title, english, color) in enumerate([
            ('ICMP', 'ICMP requests', 'ECHO REQUESTS', CYAN),
            ('TCP', 'Lab connection attempts', 'LAB TCP SYN', BLUE),
            ('FILE', 'New files', 'FILE EVENTS', GOLD),
            ('ALERT', 'Alerts', 'ALERT MESSAGES', RED),
        ]):
            card = self.panel(metric_row)
            card.grid(row=0, column=index, sticky='nsew', padx=(0 if index == 0 else 9, 0))
            metric_row.columnconfigure(index, weight=1)
            inside = tk.Frame(card, bg=PANEL)
            inside.pack(fill='both', padx=17, pady=13)
            self.label(inside, english, 9, MUTED, True).pack(anchor='w')
            value = self.label(inside, '0', 30, color, True)
            value.pack(anchor='w', pady=(5, 0))
            self.label(inside, title, 11, TEXT).pack(anchor='w')
            self.counter_labels[key] = value

        table_frame = self.panel(main)
        table_frame.pack(fill='both', expand=True, pady=(0, 18))
        section = tk.Frame(table_frame, bg=PANEL)
        section.pack(fill='x', padx=17, pady=(14, 9))
        self.label(section, 'Detected Events', 14, TEXT, True).pack(side='right')
        self.label(section, 'LIVE EVENTS STREAM', 9, GOLD, True).pack(side='left')

        tbl_container = tk.Frame(table_frame, bg=PANEL)
        tbl_container.pack(fill='both', expand=True, padx=14, pady=(0, 13))
        cols = ('time', 'kind', 'source', 'target', 'details')
        style = ttk.Style()
        style.theme_use('clam')
        style.configure('HL.Treeview', bordercolor=STROKE, lightcolor=STROKE, darkcolor=STROKE, background=PANEL, fieldbackground=PANEL, foreground=TEXT,
                        borderwidth=0, rowheight=33, font=('Segoe UI', 10))
        style.configure('HL.Treeview.Heading', background=PANEL3, foreground=MUTED, relief='flat',
                        font=('Segoe UI', 10, 'bold'), padding=(9, 11))
        style.map('HL.Treeview', background=[('selected', '#284961')], foreground=[('selected', '#FFFFFF')])
        style.map('HL.Treeview.Heading', background=[('active', PANEL3)])
        style.configure('HL.Vertical.TScrollbar', background=PANEL3, troughcolor=PANEL, borderwidth=0, arrowcolor=MUTED)
        self.tree = ttk.Treeview(tbl_container, columns=cols, show='headings', style='HL.Treeview', selectmode='browse')
        self.tree.heading('time', text='TIME')
        self.tree.heading('kind', text='EVENT')
        self.tree.heading('source', text='SOURCE')
        self.tree.heading('target', text='TARGET')
        self.tree.heading('details', text='DETAILS')
        for col, width, anchor, stretch in [
            ('time', 92, 'center', False), ('kind', 94, 'center', False),
            ('source', 144, 'center', False), ('target', 106, 'center', False),
            ('details', 360, 'w', True)]:
            self.tree.column(col, width=width, anchor=anchor, minwidth=75, stretch=stretch)
        self.tree.tag_configure('icmp', foreground=CYAN)
        self.tree.tag_configure('tcp', foreground=BLUE)
        self.tree.tag_configure('file', foreground=GOLD)
        self.tree.tag_configure('alert', foreground=RED)
        self.tree.tag_configure('other', foreground=MUTED)
        scroll = ttk.Scrollbar(tbl_container, orient='vertical', command=self.tree.yview, style='HL.Vertical.TScrollbar')
        self.tree.configure(yscrollcommand=scroll.set)
        scroll.pack(side='right', fill='y')
        self.tree.pack(side='left', fill='both', expand=True)

        bottom = tk.Frame(main, bg=BG, height=228)
        bottom.pack(side='bottom', before=table_frame, fill='x', pady=(0, 0))
        bottom.pack_propagate(False)
        bottom_left = self.panel(bottom)
        bottom_left.pack(side='left', fill='both', expand=True)
        tk.Frame(bottom, bg=BG, width=15).pack(side='left')
        bottom_right = self.panel(bottom)
        bottom_right.configure(width=258)
        bottom_right.pack(side='right', fill='y')
        bottom_right.pack_propagate(False)

        raw_head = tk.Frame(bottom_left, bg=PANEL)
        raw_head.pack(fill='x', padx=13, pady=(11, 5))
        self.label(raw_head, 'HoneyLite Raw Output', 11, TEXT, True).pack(side='right')
        self.label(raw_head, 'ORIGINAL OUTPUT', 9, GOLD, True).pack(side='left')
        raw_frame = tk.Frame(bottom_left, bg=PANEL)
        raw_frame.pack(fill='both', expand=True, padx=13, pady=(0, 12))
        self.terminal = tk.Text(raw_frame, height=9, bg='#0A1322', fg=TEXT, bd=0, relief='flat',
                                wrap='word', font=('Consolas', 9), padx=12, pady=12,
                                insertbackground=TEXT, state='disabled')
        self.terminal.tag_configure('alert', foreground=RED)
        self.terminal.tag_configure('file', foreground=GOLD)
        self.terminal.tag_configure('network', foreground=CYAN)
        self.terminal.tag_configure('system', foreground=MUTED)
        self.terminal.pack(fill='both', expand=True)

        right_content = tk.Frame(bottom_right, bg=PANEL)
        right_content.pack(fill='both', expand=True, padx=18, pady=15)
        self.label(right_content, 'SESSION INFORMATION', 9, GOLD, True).pack(anchor='w')
        self.label(right_content, 'Session Started', 12, TEXT, True).pack(anchor='e', pady=(10, 10))
        self.session_start = self.label(right_content, 'Not started yet', 11, MUTED)
        self.session_start.pack(anchor='w')
        tk.Frame(right_content, bg=STROKE, height=1).pack(fill='x', pady=13)
        self.label(right_content, 'Summary Report', 11, TEXT, True).pack(anchor='e')
        self.report_state = self.label(right_content, 'Generated when you stop', 9, MUTED, wraplength=210, justify='left')
        self.report_state.pack(anchor='w', pady=(6, 0))
        self.clock = self.label(right_content, '', 9, MUTED)
        self.clock.pack(side='bottom', anchor='w')

    def set_status(self, text: str, color: str):
        self.status_label.config(text=text)
        self.status_dot.config(fg=color)

    def start(self):
        if self.proc and self.proc.poll() is None:
            return
        missing = [f.name for f in (SCRIPT, BRIDGE, PYTHON) if not f.exists()]
        if missing:
            messagebox.showerror('Missing files', 'Required files are missing from C:\\HoneyLite_Project:\n'
                                 + '\n'.join(missing) + '\n\nKeep your existing Honeypot5_Plus_v4.py and .venv directory.')
            return
        try:
            STOP_FILE.unlink(missing_ok=True)
        except OSError:
            pass
        self.stats = {k: 0 for k in self.stats}
        for key, label in self.counter_labels.items():
            label.config(text='0')
        self.events.clear()
        self.raw.clear()
        for node in self.tree.get_children():
            self.tree.delete(node)
        self.terminal.config(state='normal')
        self.terminal.delete('1.0', 'end')
        self.terminal.config(state='disabled')
        self.report_state.config(text='Awaiting end of session')

        flags = getattr(subprocess, 'CREATE_NO_WINDOW', 0) if os.name == 'nt' else 0
        try:
            self.proc = subprocess.Popen(
                [str(PYTHON), '-u', str(BRIDGE)],
                cwd=str(BASE), stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
                stdin=subprocess.DEVNULL, bufsize=1, text=True, encoding='utf-8',
                errors='replace', creationflags=flags,
            )
        except (OSError, ValueError) as exc:
            messagebox.showerror('Unable to launch', str(exc))
            self.proc = None
            return
        self.session_start.config(text=dt.datetime.now().strftime('%Y-%m-%d  %H:%M:%S'), fg=CYAN)
        self.start_btn.config(state='disabled')
        self.stop_btn.config(state='normal', bg='#703E4D')
        self.stop_deadline = None
        self.set_status('MONITORING LIVE', GREEN)
        self.write_line('▶ GUI launched the existing Honeypot5_Plus_v4.py', 'system')
        threading.Thread(target=self.stream_output, args=(self.proc,), daemon=True).start()

    def stream_output(self, proc):
        try:
            assert proc.stdout is not None
            for line in proc.stdout:
                self.channel.put(('line', line.rstrip('\r\n')))
        except Exception as exc:
            self.channel.put(('line', f'GUI output reader error: {exc}'))
        finally:
            try:
                proc.wait()
            except OSError:
                pass
            self.channel.put(('end', proc.returncode))

    def stop(self):
        if not self.proc or self.proc.poll() is not None:
            return
        self.set_status('GENERATING REPORT...', GOLD)
        self.stop_btn.config(state='disabled')
        try:
            STOP_FILE.write_text('stop', encoding='utf-8')
        except OSError as exc:
            messagebox.showerror('Stop error', str(exc))
            self.stop_btn.config(state='normal')
            return
        self.stop_deadline = dt.datetime.now() + dt.timedelta(seconds=12)

    def poll(self):
        for _ in range(250):
            try:
                action, payload = self.channel.get_nowait()
            except queue.Empty:
                break
            if action == 'line':
                self.consume(str(payload))
            elif action == 'end':
                self.proc = None
                self.start_btn.config(state='normal')
                self.stop_btn.config(state='disabled', bg=PANEL3)
                self.stop_deadline = None
                self.set_status('STOPPED · SESSION AVAILABLE', MUTED)
                if 'Attack Report Summary:' in '\n'.join(self.raw):
                    self.report_state.config(text='Report received. Export TXT to save.', fg=GREEN)
                elif payload not in (0, None):
                    self.report_state.config(text='Process ended. Check the output.', fg=RED)
                self.write_line(f'■ Process finished (exit code: {payload})', 'system')
        if self.stop_deadline and self.proc and self.proc.poll() is None:
            if dt.datetime.now() >= self.stop_deadline:
                self.write_line('⚠ Graceful stop timed out; terminating child process.', 'alert')
                self.proc.terminate()
                self.stop_deadline = None
        if self.updating:
            self.root.after(100, self.poll)

    def tick(self):
        self.clock.config(text=dt.datetime.now().strftime('%Y-%m-%d  %H:%M:%S'))
        if self.updating:
            self.root.after(1000, self.tick)

    def write_line(self, line: str, tag='system'):
        self.terminal.config(state='normal')
        self.terminal.insert('end', line + '\n', tag)
        # Limit UI memory without removing the collected export log.
        try:
            if int(self.terminal.index('end-1c').split('.')[0]) > 1200:
                self.terminal.delete('1.0', '200.0')
        except (ValueError, tk.TclError):
            pass
        self.terminal.see('end')
        self.terminal.config(state='disabled')

    def consume(self, line: str):
        self.raw.append(line)
        timestamp = dt.datetime.now().strftime('%H:%M:%S')
        source, target, details = '-', '-', line.strip()[:200]
        kind, group, tag = None, None, 'system'
        s = line.strip()
        if 'Potential ICMP flood attack detected from IP:' in s:
            kind, group, tag = 'ALERT', 'ALERT', 'alert'
            source = s.split('IP:', 1)[-1].strip()
            target, details = 'ICMP', 'Potential ICMP flood (threshold-based alert)'
        elif s.startswith('ICMP Echo request detected from '):
            kind, group, tag = 'ICMP', 'ICMP', 'network'
            source, target, details = s.rsplit(' ', 1)[-1], 'ICMP', 'Echo Request detected'
        elif s.startswith('Detected new file:'):
            kind, group, tag = 'FILE', 'FILE', 'file'
            source, target, details = 'LOCAL', 'Downloads', s.split(':', 1)[1].strip()
        elif s.startswith('Detected ') and ' from ' in s and ' to port ' in s:
            m = re.match(r'^Detected\s+(.+?)\s+from\s+(\S+)\s+to port\s+(\d+)', s)
            if m:
                kind, group, tag = 'TCP', 'TCP', 'network'
                details, source, target = m.group(1), m.group(2), m.group(3)
        elif s.startswith('Attack Report Summary:'):
            self.report_state.config(text='Original report summary received.', fg=GREEN)
        elif s.startswith('MD5 hash:') or 'VirusTotal' in s:
            tag = 'file'

        if group:
            self.stats[group] += 1
            self.counter_labels[group].config(text=str(self.stats[group]))
        if kind:
            rec = {'time': timestamp, 'type': kind, 'source': source, 'target': target, 'details': details}
            self.events.append(rec)
            self.tree.insert('', 0, values=(timestamp, kind, source, target, details), tags=(kind.lower(),))
            if len(self.tree.get_children()) > 1000:
                self.tree.delete(self.tree.get_children()[-1])
        self.write_line(line, tag)

    def save_txt(self):
        if not self.raw:
            messagebox.showinfo('No log data', 'Start monitoring before exporting the report.')
            return
        base_name = 'HoneyLite_Session_' + dt.datetime.now().strftime('%Y%m%d_%H%M%S') + '.txt'
        path = filedialog.asksaveasfilename(defaultextension='.txt', initialfile=base_name,
                                            filetypes=[('Text report', '*.txt'), ('All files', '*.*')],
                                            title='Export HoneyLite Report')
        if not path:
            return
        try:
            with open(path, 'w', encoding='utf-8-sig') as fd:
                fd.write('HoneyLite - Console Output (original Honeypot5_Plus_v4.py)\n')
                fd.write('Exported at: ' + dt.datetime.now().isoformat(timespec='seconds') + '\n\n')
                fd.write('\n'.join(self.raw) + '\n')
            messagebox.showinfo('Saved successfully', f'Report saved to:\n{path}')
        except OSError as exc:
            messagebox.showerror('Unable to save', str(exc))

    def save_csv(self):
        if not self.events:
            messagebox.showinfo('No events yet', 'No detection events have been received.')
            return
        name = 'HoneyLite_Events_' + dt.datetime.now().strftime('%Y%m%d_%H%M%S') + '.csv'
        path = filedialog.asksaveasfilename(defaultextension='.csv', initialfile=name,
                                            filetypes=[('CSV file', '*.csv')], title='Export events')
        if not path:
            return
        try:
            with open(path, 'w', newline='', encoding='utf-8-sig') as fd:
                writer = csv.DictWriter(fd, fieldnames=['time', 'type', 'source', 'target', 'details'])
                writer.writeheader()
                writer.writerows(self.events)
            messagebox.showinfo('Export complete', f'Events saved to:\n{path}')
        except OSError as exc:
            messagebox.showerror('تعذر التصدير', str(exc))

    def on_close(self):
        if self.proc and self.proc.poll() is None:
            messagebox.showinfo('Monitor is running', 'Press STOP to generate the report before closing this dashboard.')
            return
        self.updating = False
        self.root.destroy()


def main():
    root = tk.Tk()
    Dashboard(root)
    root.mainloop()


if __name__ == '__main__':
    main()

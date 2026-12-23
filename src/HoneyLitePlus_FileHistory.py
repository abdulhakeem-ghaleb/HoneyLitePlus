"""Durable append-only history for successful File Lab operations."""
import json
import os
import threading
import uuid
from pathlib import Path
from datetime import datetime

LOCK = threading.RLock()
KINDS = {'CREATE': 'FILE-NEW', 'MODIFY': 'FILE-MOD', 'DELETE': 'FILE-DEL'}

def log_path():
    return Path(os.environ['LOCALAPPDATA']) / 'HoneyLitePlus' / 'FileHistory' / 'file_events.jsonl'

def persist_file_event(event, path=None):
    path = Path(path) if path is not None else log_path()
    if event.get('action') not in KINDS:
        raise ValueError('UNSUPPORTED_FILE_EVENT')
    entry = dict(event)
    entry['schema_version'] = 1
    entry['event_id'] = uuid.uuid4().hex
    data = (json.dumps(entry, ensure_ascii=True, separators=(',', ':')) + '\n').encode('utf-8')
    with LOCK:
        path.parent.mkdir(parents=True, exist_ok=True)
        with path.open('a+b') as fd:
            fd.seek(0, os.SEEK_END)
            if fd.tell():
                fd.seek(-1, os.SEEK_END)
                if fd.read(1) != b'\n':
                    fd.write(b'\n')
            fd.write(data)
            fd.flush()
            os.fsync(fd.fileno())
    event['event_id'] = entry['event_id']
    return entry['event_id']

def history_records(path=None):
    path = Path(path) if path is not None else log_path()
    records, seen, invalid = [], set(), 0
    with LOCK:
        try:
            fd = path.open('rb')
        except FileNotFoundError:
            return [], 0
        with fd:
            for line in fd:
                try:
                    if not line.endswith(b'\n'):
                        raise ValueError('INCOMPLETE_LINE')
                    e = json.loads(line)
                    if e['schema_version'] != 1 or e['action'] not in KINDS or not e['event_id']:
                        raise ValueError('INVALID_RECORD')
                    ts = datetime.fromisoformat(e['timestamp']).astimezone().strftime('%Y-%m-%d %H:%M:%S')
                    old, new = e['old_sha256'], e['new_sha256']
                    before, after = e['folder_before_sha256'], e['folder_after_sha256']
                    errors = e.get('folder_scan_errors', 0)
                    state = 'PARTIAL SCAN' if errors else ('CHANGED' if e['folder_changed'] else 'UNCHANGED')
                    details = (f"{e['action']} {e['filename']} | FILE {(old or '-')[:12]} -> {(new or '-')[:12]} | DOWNLOADS {state}"
                               f" | FILE_SHA256_BEFORE={old or '(not present)'} | FILE_SHA256_AFTER={new or '(deleted)'}"
                               f" | DOWNLOADS_SHA256_BEFORE={before} | DOWNLOADS_SHA256_AFTER={after} | SCAN_ERRORS={errors}")
                    rec = {'time': ts, 'type': KINDS[e['action']], 'source': e['source'], 'target': e['filename'],
                           'details': details, 'event_id': e['event_id'], 'file_event': e}
                    if e['event_id'] not in seen:
                        seen.add(e['event_id'])
                        records.append(rec)
                except (ValueError, TypeError, KeyError, AttributeError, OverflowError):
                    invalid += 1
    return records, invalid

"""Start the existing HoneyLite module and request a graceful report on Stop.

Do not modify or duplicate the original packet/file detection logic.
The GUI creates .honeylite_gui_stop_v4; the bridge turns that into a
KeyboardInterrupt in the main thread, just like Ctrl+C in PowerShell.
"""
import _thread
import importlib.util
import pathlib
import threading
import time

BASE = pathlib.Path(__file__).resolve().parent
STOP_FILE = BASE / '.honeylite_gui_stop_v4'


def watch_for_stop():
    # Let the original main() initialize its threads and enter its event loop.
    time.sleep(0.75)
    while True:
        if STOP_FILE.exists():
            try:
                STOP_FILE.unlink()
            except OSError:
                pass
            _thread.interrupt_main()
            return
        time.sleep(0.20)


if __name__ == '__main__':
    spec = importlib.util.spec_from_file_location('honeylite_original', BASE / 'Honeypot5_Plus_v4.py')
    if spec is None or spec.loader is None:
        raise RuntimeError('Cannot load Honeypot5.py')
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    threading.Thread(target=watch_for_stop, daemon=True).start()
    module.main()

"""Windowed Windows entry. Diagnostics contain no input strings, paths or tracebacks."""
import os, sys, re
from pathlib import Path
def entry():
    qa=sys.argv[1:] in (["--self-test"],["--wallet-drill"],["--render-preview"],["--preview"])
    stage="Qt-import"
    try:
        import gui
        stage="desktop-import"
        import backend, storage7, win32api, win32security, win32con, pywintypes
        if qa:
            stage="private-storage"
            storage7._principals()
        stage="desktop"
        return gui.main()
    except Exception as err:
        if not qa:raise
        name=type(err).__name__
        name=name if re.fullmatch("[A-Za-z0-9_]{1,60}",name) else "Error"
        tb=err.__traceback__
        spot="unknown.py:0"
        while tb:
            src=Path(tb.tb_frame.f_code.co_filename).name
            if src in {"gui.py","backend.py","storage7.py","windows_entry.py"}:
                spot=src+":"+str(tb.tb_lineno)
            tb=tb.tb_next
        try:
            with open("qa-failure.txt","x",encoding="ascii",newline="\n") as out:
                out.write(stage+" "+name+" "+spot+"\n")
        except OSError:pass
        return 1
if __name__=="__main__":sys.exit(entry())

from __future__ import annotations

from typing import Optional

from .console import prompt
from .deps import _TK_OK, _fldlg, _tk

def _ask_save(title: str, defaultextension: str, filetypes: list, default_name: str) -> Optional[str]:
    """Native save dialog; falls back to terminal input."""
    if _TK_OK:
        try:
            root = _tk.Tk()
            root.withdraw()
            root.attributes("-topmost", True)
            path = _fldlg.asksaveasfilename(
                title=title,
                defaultextension=defaultextension,
                initialfile=default_name,
                filetypes=filetypes + [("All files", "*.*")],
            )
            root.destroy()
            if path:
                return path
        except Exception:
            pass
    val = prompt(f"Save path for {default_name}").strip()
    return val if val else None

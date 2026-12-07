"""massrecon: unified recon store and continuous recon pipeline."""
import os

__version__ = "0.1.0"
_ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
# MASRECON_TMP: writable temp root when the code dir is read-only (Lambda)
_TMP = os.environ.get("MASRECON_TMP") or os.path.join(_ROOT, "tmp")
os.makedirs(_TMP, exist_ok=True)
os.environ["TMPDIR"] = _TMP

"""Static Binary Triage Tool for Windows PE and Linux ELF binaries."""

from .analyzer import analyze_binary
from .models import TriageReport

__version__ = "1.0.0"
__all__ = ["TriageReport", "__version__", "analyze_binary"]

"""ShieldProof: defensive security evidence you can verify."""

from .engine import analyse_events, analyse_file, analyse_text
from .models import AnalysisResult, Event, Finding, Incident, Severity
from .rules import RuleConfig, rule_catalogue, run_rules

__version__ = "1.0.0"

__all__ = [
    "AnalysisResult",
    "Event",
    "Finding",
    "Incident",
    "RuleConfig",
    "Severity",
    "__version__",
    "analyse_events",
    "analyse_file",
    "analyse_text",
    "rule_catalogue",
    "run_rules",
]

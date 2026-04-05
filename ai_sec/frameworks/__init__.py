"""
Framework plugin registry — maps FrameworkId to singleton plugin instances.
Plugins are loaded at import time and selected by CLI arguments.
"""

from ..models import FrameworkId

# Registry will be populated as framework plugins are implemented.
# Import and register each framework here:

REGISTRY = {}

# Phase 2: Governance & Compliance
try:
    from .nist_ai_rmf import NISTAIRMFFramework
    REGISTRY[FrameworkId.NIST_AI_RMF] = NISTAIRMFFramework()
except ImportError:
    pass

try:
    from .iso_42001 import ISO42001Framework
    REGISTRY[FrameworkId.ISO_42001] = ISO42001Framework()
except ImportError:
    pass

try:
    from .eu_ai_act import EUAIActFramework
    REGISTRY[FrameworkId.EU_AI_ACT] = EUAIActFramework()
except ImportError:
    pass

# Phase 3: Vulnerability & Threat Testing
try:
    from .owasp_llm_top10 import OWASPLLMTop10Framework
    REGISTRY[FrameworkId.OWASP_LLM] = OWASPLLMTop10Framework()
except ImportError:
    pass

try:
    from .owasp_agentic_top10 import OWASPAgenticTop10Framework
    REGISTRY[FrameworkId.OWASP_AGENTIC] = OWASPAgenticTop10Framework()
except ImportError:
    pass

try:
    from .mitre_atlas import MITREATLASFramework
    REGISTRY[FrameworkId.MITRE_ATLAS] = MITREATLASFramework()
except ImportError:
    pass

# Phase 4: Architecture & Maturity
try:
    from .maestro import MAESTROFramework
    REGISTRY[FrameworkId.MAESTRO] = MAESTROFramework()
except ImportError:
    pass

try:
    from .ai_trism import AITRiSMFramework
    REGISTRY[FrameworkId.AI_TRISM] = AITRiSMFramework()
except ImportError:
    pass

try:
    from .strata8 import STRATA8Framework
    REGISTRY[FrameworkId.STRATA8] = STRATA8Framework()
except ImportError:
    pass

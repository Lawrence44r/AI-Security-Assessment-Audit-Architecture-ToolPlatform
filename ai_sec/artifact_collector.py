"""
Artifact Collector — discovers, classifies, and reads security artifact files.
Extended for AI/ML-specific file types: model weights, training data, notebooks.
Also detects AI Bill of Materials (AI-BOM) components from dependency files.
"""

from __future__ import annotations
import hashlib
import re
import sys
from pathlib import Path
from typing import List, Optional, Tuple

from .models import Artifact, AIBomComponent

# Extension -> artifact_type mapping (includes AI/ML-specific types)
_EXT_TYPES = {
    # Policy / document
    ".txt": "policy", ".md": "policy", ".rst": "policy",
    ".doc": "policy", ".docx": "policy",
    # Config / code
    ".conf": "config", ".cfg": "config", ".ini": "config",
    ".yaml": "config", ".yml": "config", ".json": "config",
    ".xml": "config", ".toml": "config", ".env": "config",
    ".properties": "config", ".htaccess": "config",
    ".py": "config", ".sh": "config", ".bash": "config",
    ".ps1": "config", ".bat": "config", ".tf": "config",
    ".hcl": "config", ".rb": "config", ".js": "config",
    ".ts": "config", ".go": "config", ".rs": "config",
    ".java": "config", ".cs": "config", ".cpp": "config",
    ".proto": "config", ".graphql": "config",
    ".dockerfile": "config",
    # Jupyter notebooks
    ".ipynb": "config",
    # Logs
    ".log": "log", ".audit": "log", ".syslog": "log",
    # Diagrams / binary docs (presence-only)
    ".pdf": "diagram", ".png": "diagram", ".jpg": "diagram",
    ".jpeg": "diagram", ".svg": "diagram", ".vsd": "diagram",
    ".vsdx": "diagram", ".drawio": "diagram", ".pptx": "diagram",
    # AI model files (presence-only — binary)
    ".onnx": "model", ".pt": "model", ".pth": "model",
    ".h5": "model", ".hdf5": "model",
    ".pkl": "model",           # Pickle — security risk indicator
    ".safetensors": "model",
    ".gguf": "model", ".ggml": "model",
    ".bin": "model",           # Common for transformer weights
    ".mlmodel": "model",       # CoreML
    ".tflite": "model",        # TensorFlow Lite
    # AI training / embedding data (presence-only)
    ".parquet": "data", ".jsonl": "data", ".npy": "data",
    ".npz": "data", ".csv": "data", ".arrow": "data",
}

# AI packages to detect in requirements.txt / pyproject.toml
_AI_PACKAGES = {
    "openai": "OpenAI API Client",
    "anthropic": "Anthropic API Client",
    "langchain": "LangChain Framework",
    "langchain-core": "LangChain Core",
    "langchain-community": "LangChain Community",
    "langgraph": "LangGraph Agent Framework",
    "llama-index": "LlamaIndex RAG Framework",
    "llamaindex": "LlamaIndex RAG Framework",
    "transformers": "HuggingFace Transformers",
    "torch": "PyTorch",
    "tensorflow": "TensorFlow",
    "keras": "Keras",
    "sentence-transformers": "Sentence Transformers (Embeddings)",
    "chromadb": "ChromaDB Vector Database",
    "pinecone-client": "Pinecone Vector Database",
    "weaviate-client": "Weaviate Vector Database",
    "qdrant-client": "Qdrant Vector Database",
    "milvus": "Milvus Vector Database",
    "faiss-cpu": "FAISS Vector Search",
    "faiss-gpu": "FAISS Vector Search (GPU)",
    "cohere": "Cohere API Client",
    "huggingface-hub": "HuggingFace Hub",
    "autogen": "AutoGen Multi-Agent",
    "crewai": "CrewAI Agent Framework",
    "dspy": "DSPy Programming Framework",
    "guardrails-ai": "Guardrails AI",
    "nemoguardrails": "NVIDIA NeMo Guardrails",
    "promptflow": "Azure Prompt Flow",
    "semantic-kernel": "Microsoft Semantic Kernel",
    "boto3": "AWS SDK (check for Bedrock usage)",
    "google-generativeai": "Google Gemini API",
    "replicate": "Replicate Model Hosting",
    "together": "Together AI",
    "vllm": "vLLM Inference Engine",
    "ray": "Ray Distributed Computing",
    "mlflow": "MLflow Model Registry",
    "wandb": "Weights & Biases Experiment Tracking",
    "datasets": "HuggingFace Datasets",
    "evaluate": "HuggingFace Evaluate",
    "peft": "Parameter-Efficient Fine-Tuning",
    "trl": "Transformer RL (Fine-tuning)",
    "unsloth": "Unsloth Fast Fine-tuning",
    "litellm": "LiteLLM Multi-Provider Proxy",
}

_MAX_LINES = 50_000
_WARN_BYTES = 10 * 1024 * 1024  # 10 MB


class Collector:
    """Collects and classifies security artifact files, including AI-BOM detection."""

    def __init__(self, verbose: bool = False):
        self._verbose = verbose
        self._seen_hashes: set = set()
        self.ai_bom: List[AIBomComponent] = []

    def collect(
        self,
        paths: Optional[List[str]] = None,
        directories: Optional[List[str]] = None,
        recursive: bool = True,
        extensions: Optional[List[str]] = None,
    ) -> List[Artifact]:
        artifacts: List[Artifact] = []
        target_exts = {e.lower() if e.startswith(".") else f".{e.lower()}"
                       for e in (extensions or [])} or None

        for p in (paths or []):
            a = self._process(Path(p), target_exts)
            if a:
                artifacts.append(a)

        for d in (directories or []):
            dp = Path(d)
            if not dp.is_dir():
                self._warn(f"Directory not found, skipping: {d}")
                continue
            glob = "**/*" if recursive else "*"
            for fp in sorted(dp.glob(glob)):
                if fp.is_file():
                    a = self._process(fp, target_exts)
                    if a:
                        artifacts.append(a)

        # Detect AI-BOM components from collected artifacts
        self._detect_ai_bom(artifacts)

        return artifacts

    def _process(self, path: Path, target_exts: Optional[set]) -> Optional[Artifact]:
        if not path.exists() or not path.is_file():
            self._warn(f"File not found: {path}")
            return None

        ext = path.suffix.lower()
        # Special case: Dockerfile without extension
        if path.name.lower() in ("dockerfile", "dockerfile.dev", "dockerfile.prod"):
            ext = ".dockerfile"

        if target_exts and ext not in target_exts:
            return None

        artifact_type = _EXT_TYPES.get(ext, "other")

        size = path.stat().st_size
        if size > _WARN_BYTES:
            self._warn(f"Large file ({size // 1024}KB): {path.name}")

        content_hash = self._hash_file(path)
        if content_hash in self._seen_hashes:
            return None
        self._seen_hashes.add(content_hash)

        is_binary = self._is_binary(path)
        readable = not is_binary and artifact_type not in ("model", "data", "diagram")
        lines: List[str] = []

        if readable:
            lines, ok = self._read_text(path)
            if not ok:
                readable = False

        return Artifact(
            path=path,
            artifact_type=artifact_type,
            size_bytes=size,
            content_hash=content_hash,
            readable=readable,
            raw_lines=lines,
        )

    def _detect_ai_bom(self, artifacts: List[Artifact]) -> None:
        """Scan artifacts for AI supply chain components."""
        for art in artifacts:
            # Detect model files
            if art.artifact_type == "model":
                risk = ""
                if art.path.suffix.lower() == ".pkl":
                    risk = "CRITICAL: Pickle files allow arbitrary code execution via deserialization"
                self.ai_bom.append(AIBomComponent(
                    component_type="model_file",
                    name=art.name,
                    source=art.short_path,
                    risk_notes=risk,
                ))

            # Detect training data files
            if art.artifact_type == "data":
                self.ai_bom.append(AIBomComponent(
                    component_type="training_data",
                    name=art.name,
                    source=art.short_path,
                ))

            # Scan requirements.txt, pyproject.toml, Pipfile for AI packages
            if not art.readable:
                continue
            fname = art.name.lower()
            if fname in ("requirements.txt", "requirements-dev.txt", "requirements-ai.txt"):
                self._scan_requirements_txt(art)
            elif fname in ("pyproject.toml", "setup.cfg", "setup.py", "pipfile"):
                self._scan_pyproject(art)

    def _scan_requirements_txt(self, art: Artifact) -> None:
        pkg_pattern = re.compile(r'^([a-zA-Z0-9_-]+)')
        for line in art.raw_lines:
            line = line.strip()
            if not line or line.startswith("#"):
                continue
            m = pkg_pattern.match(line)
            if m:
                pkg = m.group(1).lower()
                if pkg in _AI_PACKAGES:
                    # Extract version if present
                    ver = ""
                    ver_match = re.search(r'[=<>!~]+(.+)', line)
                    if ver_match:
                        ver = ver_match.group(1).strip()
                    self.ai_bom.append(AIBomComponent(
                        component_type="ai_package",
                        name=pkg,
                        version=ver,
                        source=art.short_path,
                        risk_notes=_AI_PACKAGES[pkg],
                    ))

    def _scan_pyproject(self, art: Artifact) -> None:
        content = "\n".join(art.raw_lines).lower()
        for pkg, desc in _AI_PACKAGES.items():
            if pkg in content:
                self.ai_bom.append(AIBomComponent(
                    component_type="ai_package",
                    name=pkg,
                    source=art.short_path,
                    risk_notes=desc,
                ))

    def _hash_file(self, path: Path) -> str:
        h = hashlib.sha256()
        try:
            with open(path, "rb") as f:
                for chunk in iter(lambda: f.read(65536), b""):
                    h.update(chunk)
        except OSError:
            return "error"
        return h.hexdigest()[:16]

    def _is_binary(self, path: Path) -> bool:
        try:
            with open(path, "rb") as f:
                chunk = f.read(512)
            return b"\x00" in chunk
        except OSError:
            return True

    def _read_text(self, path: Path) -> Tuple[List[str], bool]:
        for enc in ("utf-8", "latin-1"):
            try:
                with open(path, "r", encoding=enc, errors="replace") as f:
                    lines = []
                    for i, line in enumerate(f):
                        if i >= _MAX_LINES:
                            break
                        lines.append(line.rstrip("\n\r"))
                return lines, True
            except (OSError, UnicodeError):
                continue
        return [], False

    def _warn(self, msg: str) -> None:
        if self._verbose:
            print(f"[collector] WARNING: {msg}", file=sys.stderr)

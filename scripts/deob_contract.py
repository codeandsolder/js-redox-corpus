"""Current engine invocation and validation shared by corpus consumers."""
import hashlib
import json
import subprocess
from pathlib import Path

DEFAULT_MAX_ITERATIONS = 64

DEOB_REFUSAL_PREFIX = "Error: source rejected by safe deobfuscation: "


def sha256_file(path: Path) -> str:
    with path.open("rb") as stream:
        return hashlib.file_digest(stream, "sha256").hexdigest()


def classify_deob_failure(message: str) -> tuple[str, str | None]:
    if message.startswith("timeout after "):
        return "timeout", None
    if message.startswith(DEOB_REFUSAL_PREFIX):
        reason = message[len(DEOB_REFUSAL_PREFIX):].strip()
        if reason:
            return "refused", reason
    return "error", None


def run_deob(binary: Path, source: Path, output: Path, report: Path, timeout: float, max_iterations: int = DEFAULT_MAX_ITERATIONS):
    """Return proof, status, reason and error; infrastructure failures raise."""
    input_sha = sha256_file(source)
    try:
        cp = subprocess.run(
            [str(binary), "source", str(source), str(output), "--report", str(report), "--max-iterations", str(max_iterations)],
            capture_output=True, text=True, timeout=timeout,
        )
    except subprocess.TimeoutExpired:
        return None, "timeout", None, f"timeout after {timeout:g}s"
    if cp.returncode:
        message = (cp.stderr or cp.stdout or f"exit {cp.returncode}").strip()[:4000]
        status, reason = classify_deob_failure(message)
        if status != "refused":
            raise RuntimeError(f"deobfuscator failed for {source}: {message}")
        return None, status, reason, message
    if not output.is_file() or not report.is_file():
        raise RuntimeError(f"missing deobfuscation artifacts for {source}")
    proof = json.loads(report.read_text())
    output_sha = sha256_file(output)
    if (
        proof.get("schema") != "js-safe-deobfuscate/v3"
        or proof.get("input_sha256") != input_sha
        or proof.get("output_sha256") != output_sha
        or type(proof.get("analysis_complete")) is not bool
        or type(proof.get("iterations")) is not int
        or not 0 <= proof["iterations"] <= max_iterations
        or proof.get("safe_static_only") is not True
        or proof.get("presentation_formatted") is not False
        or proof.get("runtime_semantics_preserved_by_design") is not True
    ):
        raise RuntimeError(f"invalid deobfuscation proof for {source}")
    return proof, "ok", None, None

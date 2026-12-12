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


def completion_status(proof: dict) -> str:
    """Return the validated report's exact completion classification."""
    analysis = proof["analysis"]
    return "preserved" if analysis["status"] == "preserved" else analysis["completion"]["status"]


def validate_proof(proof: dict, input_sha: str, output_sha: str, source: Path, limit: int) -> None:
    """Verify the current v4 contract without relabeling historical evidence."""
    def invalid():
        raise RuntimeError(f"invalid deobfuscation proof for {source}")

    if not isinstance(proof, dict):
        invalid()
    iterations = proof.get("iterations")
    transforms = proof.get("transforms")
    mode = {".mjs": "module", ".cjs": "commonjs"}.get(source.suffix.lower(), "auto")
    if (
        proof.get("schema") != "js-safe-deobfuscate/v4"
        or proof.get("source_mode") != mode
        or proof.get("input_sha256") != input_sha
        or proof.get("output_sha256") != output_sha
        or proof.get("analysis_source_sha256") != output_sha
        or proof.get("changed") is not (input_sha != output_sha)
        or type(iterations) is not int
        or not 0 <= iterations <= limit
        or not isinstance(transforms, dict)
        or any(type(v) is not int or v < 0 for v in transforms.values())
        or proof.get("safe_static_only") is not True
        or proof.get("presentation_formatted") is not False
        or proof.get("runtime_semantics_preserved_by_design") is not True
    ):
        invalid()
    analysis = proof.get("analysis")
    if not isinstance(analysis, dict):
        invalid()
    if analysis.get("status") == "preserved":
        if (input_sha != output_sha or iterations != 0 or transforms
                or not isinstance(analysis.get("reason"), str) or not analysis["reason"]):
            invalid()
        return
    if analysis.get("status") != "validated":
        invalid()
    completion = analysis.get("completion")
    if not isinstance(completion, dict):
        invalid()
    status = completion.get("status")
    if status == "fixed_point" and iterations < limit:
        return
    if status == "iteration_limit" and iterations == limit:
        return
    if status == "cycle":
        cycle = completion.get("cycle")
        if isinstance(cycle, dict):
            first = cycle.get("first_seen_iteration")
            repeated = cycle.get("repeated_at_iteration")
            period = cycle.get("period")
            if (
                type(first) is int and type(repeated) is int and type(period) is int
                and 0 <= first < repeated == iterations
                and period == repeated - first >= 2
                and cycle.get("source_sha256") == output_sha
            ):
                return
    invalid()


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
    validate_proof(proof, input_sha, output_sha, source, max_iterations)
    if completion_status(proof) == "preserved":
        return proof, "preserved", proof["analysis"]["reason"], None
    return proof, "ok", None, None

import hashlib
import mimetypes
from pathlib import Path
from datetime import datetime


DANGEROUS_EXTENSIONS = [
    ".exe", ".bat", ".cmd", ".ps1",
    ".vbs", ".js", ".scr", ".msi",
    ".com", ".hta", ".jar"
]


def calculate_sha256(file_path):
    sha256 = hashlib.sha256()

    with open(file_path, "rb") as file:
        for chunk in iter(lambda: file.read(4096), b""):
            sha256.update(chunk)

    return sha256.hexdigest()


def scan_file(file_path):
    path = Path(file_path)

    if not path.exists():
        raise FileNotFoundError("File does not exist.")

    if not path.is_file():
        raise ValueError("Selected path is not a file.")

    file_size = path.stat().st_size
    modified_time = datetime.fromtimestamp(
        path.stat().st_mtime
    ).strftime("%Y-%m-%d %H:%M:%S")

    extension = path.suffix.lower()
    mime_type, _ = mimetypes.guess_type(str(path))

    sha256 = calculate_sha256(path)

    score = 0
    findings = []

    if extension in DANGEROUS_EXTENSIONS:
        score += 30
        findings.append(
            f"Executable or potentially risky extension: {extension}"
        )

    if not extension:
        score += 10
        findings.append("File has no extension.")

    if file_size == 0:
        score += 10
        findings.append("File is empty.")

    if not mime_type:
        findings.append("File MIME type could not be identified.")
    else:
        findings.append(f"MIME type: {mime_type}")

    if score >= 60:
        risk_level = "High"
    elif score >= 30:
        risk_level = "Medium"
    else:
        risk_level = "Low"

    return {
        "file_name": path.name,
        "file_path": str(path.resolve()),
        "file_size": file_size,
        "extension": extension,
        "mime_type": mime_type or "Unknown",
        "modified_time": modified_time,
        "sha256": sha256,
        "risk_score": score,
        "risk_level": risk_level,
        "findings": findings
    }
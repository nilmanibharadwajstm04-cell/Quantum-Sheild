from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass
from pathlib import Path
import re
import socket
import ssl
from urllib.parse import urlparse

from cryptography import x509
from cryptography.hazmat.primitives.asymmetric import dsa, ec, ed448, ed25519, rsa
import httpx

SKIP_DIRS = {".git", ".venv", "venv", "node_modules", "dist", "build", "__pycache__", ".pytest_cache", "vendor"}
SCAN_EXTS = {
    ".py", ".js", ".ts", ".tsx", ".jsx", ".go", ".java", ".rs",
    ".pem", ".conf", ".yaml", ".yml", ".json", ".env", ".tf", ".txt",
}
PRIORITY_KEYWORDS = ("auth", "crypt", "tls", "ssl", "jwt", "key", "cert", "sec", "token", "config")


@dataclass(frozen=True)
class Rule:
    id: str
    algorithm: str
    severity: str
    quantum_threat: str
    replacement: str
    pattern: re.Pattern[str]


RULES: list[Rule] = [
    Rule(
        id="QS-RSA",
        algorithm="RSA",
        severity="CRITICAL",
        quantum_threat="Shor's algorithm factors RSA moduli in polynomial time — vulnerable to Harvest Now, Decrypt Later.",
        replacement="Replace RSA key exchange with ML-KEM-768 (FIPS 203) and RSA signatures with ML-DSA-65 (FIPS 204).",
        pattern=re.compile(
            r"(RSA\.generate|rsa\.generate_private_key|BEGIN RSA PRIVATE KEY|"
            r"\b(?:RS256|RS384|RS512|PS256|PS384|PS512)\b|PKCS1v15|OAEP|"
            r"TLS_RSA_WITH_|ssh-rsa|generateKeyPair\(['\"]rsa|getInstance\(['\"]RSA)",
            re.IGNORECASE,
        ),
    ),
    Rule(
        id="QS-ECC",
        algorithm="ECC / ECDSA / ECDH",
        severity="CRITICAL",
        quantum_threat="Shor's algorithm solves the elliptic-curve discrete logarithm problem — vulnerable to HNDL.",
        replacement="Migrate to ML-KEM-768 (or X25519+ML-KEM-768 hybrid) for key exchange and ML-DSA-65 for signatures.",
        pattern=re.compile(
            r"(ec\.generate_private_key|ECC\.generate|BEGIN EC PRIVATE KEY|"
            r"\b(?:ECDSA|ECDH|ECDHE|secp256r1|secp384r1|secp521r1|prime256v1|X25519|Ed25519|Ed448)\b|"
            r"\b(?:ES256|ES384|ES512)\b|createECDH|TLS_ECDHE_)",
            re.IGNORECASE,
        ),
    ),
    Rule(
        id="QS-DH",
        algorithm="DSA / Diffie-Hellman",
        severity="CRITICAL",
        quantum_threat="Shor's algorithm breaks finite-field discrete logarithm schemes (DSA/DH) — vulnerable to HNDL.",
        replacement="Replace DH/DSA with ML-KEM-768 (FIPS 203) and ML-DSA-65 (FIPS 204).",
        pattern=re.compile(
            r"(dh\.generate_parameters|dsa\.generate_private_key|BEGIN DSA PRIVATE KEY|"
            r"createDiffieHellman|DiffieHellman|TLS_DHE_)",
            re.IGNORECASE,
        ),
    ),
    Rule(
        id="QS-WEAK-CIPHER",
        algorithm="Legacy Symmetric Cipher (DES/3DES/RC4)",
        severity="HIGH",
        quantum_threat="Broken classically and further weakened by Grover's algorithm.",
        replacement="Replace with AES-256-GCM or ChaCha20-Poly1305.",
        pattern=re.compile(r"\b(?:3DES|TripleDES|DES|RC4|Blowfish)\b"),
    ),
    Rule(
        id="QS-WEAK-HASH",
        algorithm="Weak Hash (MD5 / SHA-1)",
        severity="HIGH",
        quantum_threat="Collision-broken classically and weakened by quantum search.",
        replacement="Upgrade to SHA-256, SHA-384, or SHA3-256.",
        pattern=re.compile(r"(hashlib\.(?:md5|sha1)|\b(?:MD5|SHA-?1)\b)"),
    ),
    Rule(
        id="QS-AES128",
        algorithm="AES-128",
        severity="MEDIUM",
        quantum_threat="Grover's algorithm halves symmetric key strength (AES-128 -> ~64-bit post-quantum security).",
        replacement="Upgrade to AES-256-GCM for 128-bit post-quantum security margin.",
        pattern=re.compile(r"(AES[-_]?128|AESGCM\.generate_key\(128\)|key_size\s*=\s*128)", re.IGNORECASE),
    ),
]


def _generate_patch_line(rule_id: str, line: str, filename: str) -> str:
    lower = line.lower()
    is_js = filename.endswith((".js", ".ts", ".jsx", ".tsx"))
    is_conf = filename.endswith((".conf", ".nginx", ".yaml", ".yml", ".env"))

    if rule_id == "QS-RSA":
        if re.search(r"\b(?:RS256|RS384|RS512|PS256|PS384|PS512)\b", line):
            return re.sub(r"\b(?:RS256|RS384|RS512|PS256|PS384|PS512)\b", "ML-DSA-65", line) + "  # PQC FIPS 204"
        if is_conf or "tls_rsa" in lower:
            return "ssl_ciphers TLS_AES_256_GCM_SHA384;  # Hybrid PQC TLS 1.3 (X25519MLKEM768)"
        if is_js:
            return "// Replace RSA with @noble/post-quantum ml_kem768.keygen() (FIPS 203)"
        return "ek, dk = ML_KEM_768.keygen()  # NIST FIPS 203 (replaces vulnerable RSA)"

    if rule_id == "QS-ECC":
        if re.search(r"\b(?:ES256|ES384|ES512)\b", line):
            return re.sub(r"\b(?:ES256|ES384|ES512)\b", "ML-DSA-65", line) + "  # PQC FIPS 204"
        if is_conf or any(k in lower for k in ("prime256v1", "secp256r1", "tls_ecdhe", "ssl_ecdh")):
            return "ssl_ecdh_curve X25519MLKEM768:X25519;  # Hybrid PQC key exchange"
        if is_js:
            return "// Replace ECDH/ECDSA with ML-KEM-768 / ML-DSA-65 hybrid"
        return "ek, dk = ML_KEM_768.keygen()  # NIST FIPS 203 (replaces vulnerable ECC)"

    if rule_id == "QS-DH":
        return "ek, dk = ML_KEM_768.keygen()  # Replace legacy DH/DSA with ML-KEM-768"

    if rule_id == "QS-WEAK-CIPHER":
        return "cipher = AESGCM(AESGCM.generate_key(bit_length=256))  # Post-quantum safe AES-256-GCM"

    if rule_id == "QS-WEAK-HASH":
        if "hashlib" in lower:
            return re.sub(r"hashlib\.(?:md5|sha1)", "hashlib.sha384", line)
        return "digest_alg = 'SHA-384'  # Post-quantum collision resistant"

    if rule_id == "QS-AES128":
        return re.sub(r"128", "256", line) + "  # 128-bit post-quantum Grover margin"

    return "# Migrate to NIST PQC (ML-KEM-768 / ML-DSA-65)"


def _format_patch_diff(filename: str, lineno: int, old_line: str, new_line: str) -> str:
    return (
        f"--- a/{filename}\n"
        f"+++ b/{filename}\n"
        f"@@ -{lineno},1 +{lineno},1 @@\n"
        f"- {old_line}\n"
        f"+ {new_line}"
    )


def scan_text(content: str, filename: str = "snippet.py") -> list[dict]:
    findings: list[dict] = []
    for lineno, line in enumerate(content.splitlines(), start=1):
        stripped = line.strip()
        if not stripped:
            continue
        for rule in RULES:
            if rule.pattern.search(line):
                patched = _generate_patch_line(rule.id, stripped, filename)
                findings.append(
                    {
                        "rule_id": rule.id,
                        "file": filename,
                        "line": lineno,
                        "snippet": stripped[:160],
                        "algorithm": rule.algorithm,
                        "severity": rule.severity,
                        "quantum_threat": rule.quantum_threat,
                        "replacement": rule.replacement,
                        "patch_diff": _format_patch_diff(filename, lineno, stripped[:120], patched),
                    }
                )
    return findings


def _parse_github_repo(repo_input: str) -> tuple[str, str]:
    raw = repo_input.strip().rstrip("/")
    if raw.startswith(("http://", "https://")):
        parsed = urlparse(raw)
        if parsed.netloc.lower() not in {"github.com", "www.github.com"}:
            raise ValueError("Only github.com repository URLs are supported")
        parts = [p for p in parsed.path.split("/") if p]
        if len(parts) < 2:
            raise ValueError("Invalid GitHub URL; expected https://github.com/owner/repo")
        owner, repo = parts[0], parts[1]
    else:
        parts = [p for p in raw.split("/") if p]
        if len(parts) != 2:
            raise ValueError("Expected owner/repo or https://github.com/owner/repo")
        owner, repo = parts[0], parts[1]

    if repo.endswith(".git"):
        repo = repo[:-4]
    if not re.fullmatch(r"[A-Za-z0-9_.-]+", owner) or not re.fullmatch(r"[A-Za-z0-9_.-]+", repo):
        raise ValueError("Invalid GitHub owner/repo characters")
    return owner, repo


def _scan_github_repo(repo_input: str) -> tuple[list[dict], int, dict]:
    owner, repo = _parse_github_repo(repo_input)
    headers = {"Accept": "application/vnd.github+json", "User-Agent": "Quantum-Shield"}

    with httpx.Client(timeout=12.0, headers=headers, follow_redirects=True) as client:
        meta_resp = client.get(f"https://api.github.com/repos/{owner}/{repo}")
        if meta_resp.status_code == 404:
            raise FileNotFoundError(f"GitHub repository not found: {owner}/{repo}")
        if meta_resp.status_code in (403, 429):
            raise RuntimeError("GitHub API rate limit reached; try again shortly or paste code directly")
        meta_resp.raise_for_status()
        meta = meta_resp.json()
        branch = meta.get("default_branch", "main")

        tree_resp = client.get(
            f"https://api.github.com/repos/{owner}/{repo}/git/trees/{branch}?recursive=1"
        )
        tree_resp.raise_for_status()
        tree = tree_resp.json().get("tree", [])

        candidates = []
        for item in tree:
            if item.get("type") != "blob":
                continue
            path = item.get("path", "")
            size = item.get("size", 0)
            if size > 150_000:
                continue
            p = Path(path)
            if any(part in SKIP_DIRS for part in p.parts):
                continue
            if p.suffix.lower() not in SCAN_EXTS:
                continue
            prio = 0 if any(kw in path.lower() for kw in PRIORITY_KEYWORDS) else 1
            candidates.append((prio, path))

        candidates.sort(key=lambda x: (x[0], len(x[1])))
        selected = [path for _, path in candidates[:25]]

        def fetch_one(file_path: str) -> tuple[str, str]:
            url = f"https://raw.githubusercontent.com/{owner}/{repo}/{branch}/{file_path}"
            r = client.get(url)
            if r.status_code == 200:
                return file_path, r.text
            return file_path, ""

        findings: list[dict] = []
        files_scanned = 0
        with ThreadPoolExecutor(max_workers=6) as pool:
            for file_path, text in pool.map(fetch_one, selected):
                if text:
                    files_scanned += 1
                    findings.extend(scan_text(text, file_path))

    target_info = {
        "mode": "github",
        "repo": f"{owner}/{repo}",
        "branch": branch,
        "language": meta.get("language") or "Mixed",
        "files_matched": len(candidates),
        "files_scanned": files_scanned,
    }
    return findings, files_scanned, target_info


def _parse_domain_host(domain_input: str) -> tuple[str, int]:
    raw = domain_input.strip()
    if not raw:
        raise ValueError("Domain cannot be empty")
    if "://" not in raw:
        raw = f"https://{raw}"
    parsed = urlparse(raw)
    host = parsed.hostname
    if not host or not re.fullmatch(r"[A-Za-z0-9.-]+", host):
        raise ValueError(f"Invalid domain hostname: {domain_input}")
    port = parsed.port or 443
    return host, port


def _scan_domain_tls(domain_input: str) -> tuple[list[dict], int, dict]:
    host, port = _parse_domain_host(domain_input)
    ctx = ssl.create_default_context()
    try:
        with socket.create_connection((host, port), timeout=6.0) as sock:
            with ctx.wrap_socket(sock, server_hostname=host) as ssock:
                tls_version = ssock.version() or "Unknown"
                cipher_info = ssock.cipher() or ("Unknown", tls_version, 0)
                der_cert = ssock.getpeercert(binary_form=True)
    except (OSError, ssl.SSLError) as exc:
        raise RuntimeError(f"TLS connection to {host}:{port} failed: {exc}") from exc

    cert = x509.load_der_x509_certificate(der_cert)
    pub = cert.public_key()
    sig_alg = getattr(cert.signature_algorithm_oid, "_name", str(cert.signature_algorithm_oid))

    if isinstance(pub, rsa.RSAPublicKey):
        key_desc = f"RSA-{pub.key_size}"
        is_shor_vuln = True
    elif isinstance(pub, ec.EllipticCurvePublicKey):
        key_desc = f"ECC ({pub.curve.name}, {pub.key_size}-bit)"
        is_shor_vuln = True
    elif isinstance(pub, ed25519.Ed25519PublicKey):
        key_desc = "Ed25519"
        is_shor_vuln = True
    elif isinstance(pub, ed448.Ed448PublicKey):
        key_desc = "Ed448"
        is_shor_vuln = True
    elif isinstance(pub, dsa.DSAPublicKey):
        key_desc = f"DSA-{pub.key_size}"
        is_shor_vuln = True
    else:
        key_desc = type(pub).__name__
        is_shor_vuln = False

    cipher_name, _, cipher_bits = cipher_info
    findings: list[dict] = []

    if is_shor_vuln:
        old_line = f"ssl_certificate_key {key_desc}; sig={sig_alg}"
        new_line = "ssl_certificate_key hybrid_ML-DSA-65;  # NIST FIPS 204 PQC certificate"
        findings.append(
            {
                "rule_id": "QS-TLS-CERT",
                "file": f"{host}:{port} (X.509 Leaf Cert)",
                "line": 1,
                "snippet": old_line,
                "algorithm": key_desc,
                "severity": "CRITICAL",
                "quantum_threat": f"Leaf certificate relies on {key_desc} ({sig_alg}), broken by Shor's algorithm.",
                "replacement": "Plan migration to ML-DSA-65 (FIPS 204) / hybrid X.509 certificates as CAs roll out PQC.",
                "patch_diff": _format_patch_diff("nginx-tls.conf", 12, old_line, new_line),
            }
        )

    # Standard TLS 1.3 today typically uses classical X25519/ECDHE unless hybrid X25519MLKEM768 is negotiated
    if "MLKEM" not in cipher_name.upper():
        old_kex = f"tls={tls_version} cipher={cipher_name} ({cipher_bits}-bit)"
        new_kex = "ssl_ecdh_curve X25519MLKEM768:X25519;  # Enable hybrid PQC TLS 1.3 KEM (FIPS 203)"
        findings.append(
            {
                "rule_id": "QS-TLS-KEX",
                "file": f"{host}:{port} (TLS Handshake)",
                "line": 2,
                "snippet": old_kex,
                "algorithm": f"{tls_version} Classical Key Exchange",
                "severity": "CRITICAL",
                "quantum_threat": "Recorded TLS sessions without hybrid ML-KEM key exchange are vulnerable to Harvest Now, Decrypt Later.",
                "replacement": "Enable hybrid X25519MLKEM768 in OpenSSL 3.5+ / Nginx / Cloudflare / BoringSSL.",
                "patch_diff": _format_patch_diff("nginx-tls.conf", 18, old_kex, new_kex),
            }
        )

    if cipher_bits and cipher_bits <= 128:
        old_sym = f"cipher={cipher_name} ({cipher_bits}-bit)"
        new_sym = "ssl_ciphers TLS_AES_256_GCM_SHA384:TLS_CHACHA20_POLY1305_SHA256;"
        findings.append(
            {
                "rule_id": "QS-TLS-AES128",
                "file": f"{host}:{port} (Symmetric Cipher)",
                "line": 3,
                "snippet": old_sym,
                "algorithm": f"{cipher_bits}-bit Symmetric Cipher",
                "severity": "MEDIUM",
                "quantum_threat": "Grover's algorithm reduces 128-bit symmetric security to ~64 bits.",
                "replacement": "Prefer TLS_AES_256_GCM_SHA384 for 128-bit post-quantum security.",
                "patch_diff": _format_patch_diff("nginx-tls.conf", 22, old_sym, new_sym),
            }
        )

    target_info = {
        "mode": "domain",
        "host": host,
        "port": port,
        "tls_version": tls_version,
        "cipher_suite": cipher_name,
        "cipher_bits": cipher_bits,
        "cert_public_key": key_desc,
        "cert_signature_alg": sig_alg,
        "cert_subject": cert.subject.rfc4514_string(),
        "cert_expires": cert.not_valid_after_utc.strftime("%Y-%m-%d"),
    }
    return findings, 1, target_info


def _build_scan_response(findings: list[dict], files_scanned: int, target_info: dict) -> dict:
    critical = sum(1 for f in findings if f["severity"] == "CRITICAL")
    high = sum(1 for f in findings if f["severity"] == "HIGH")
    medium = sum(1 for f in findings if f["severity"] == "MEDIUM")
    risk_score = min(100, critical * 25 + high * 12 + medium * 5)
    readiness_score = max(0, 100 - risk_score)
    risk_level = (
        "CRITICAL" if risk_score >= 50 else "HIGH" if risk_score >= 25 else "MEDIUM" if risk_score > 0 else "LOW"
    )

    if not findings:
        summary = f"Scanned {files_scanned} target(s): no quantum-vulnerable primitives detected (Quantum Risk Score: 0/100)."
    else:
        summary = (
            f"Scanned {files_scanned} target(s): {len(findings)} finding(s) "
            f"({critical} critical HNDL, {high} high, {medium} medium). "
            f"Quantum Risk Score: {risk_score}/100 ({risk_level})."
        )

    return {
        "risk_score": risk_score,
        "risk_level": risk_level,
        "readiness_score": readiness_score,
        "total_findings": len(findings),
        "critical_count": critical,
        "high_count": high,
        "medium_count": medium,
        "files_scanned": files_scanned,
        "target_info": target_info,
        "findings": findings,
        "summary": summary,
    }


def scan_target(
    code: str | None = None,
    filename: str = "snippet.py",
    directory: str | None = None,
    github_repo: str | None = None,
    domain: str | None = None,
) -> dict:
    if github_repo and github_repo.strip():
        findings, files_scanned, target_info = _scan_github_repo(github_repo)
        return _build_scan_response(findings, files_scanned, target_info)

    if domain and domain.strip():
        findings, files_scanned, target_info = _scan_domain_tls(domain)
        return _build_scan_response(findings, files_scanned, target_info)

    findings: list[dict] = []
    files_scanned = 0
    mode = "snippet"

    if code is not None and code.strip():
        findings.extend(scan_text(code, filename or "snippet.py"))
        files_scanned += 1

    if directory is not None and directory.strip():
        mode = "directory"
        root = Path(directory).resolve()
        if not root.exists():
            raise FileNotFoundError(f"Path not found: {directory}")
        if root.is_file():
            targets = [root]
        else:
            targets = []
            for p in root.rglob("*"):
                if any(part in SKIP_DIRS for part in p.parts):
                    continue
                if p.is_file() and p.suffix.lower() in SCAN_EXTS:
                    targets.append(p)
                    if len(targets) >= 200:
                        break
        for path in targets:
            if path.stat().st_size > 200_000:
                continue
            try:
                text = path.read_text(encoding="utf-8", errors="ignore")
            except OSError:
                continue
            rel = str(path.relative_to(root)) if root.is_dir() else path.name
            findings.extend(scan_text(text, rel))
            files_scanned += 1

    return _build_scan_response(findings, files_scanned, {"mode": mode})

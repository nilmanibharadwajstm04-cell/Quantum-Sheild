from pathlib import Path
import sys

import streamlit as st

_HERE = Path(__file__).resolve().parent
for _candidate in (_HERE / "backend", _HERE):
    if (_candidate / "app" / "crypto.py").exists():
        sys.path.insert(0, str(_candidate))
        from app.crypto import aes_gcm_decrypt, aes_gcm_encrypt, compare_pqc_vs_classical
        from app.quantum import VALID_SHOR_BASES, run_bb84, run_shor_n15
        from app.scanner import scan_target
        break
else:
    _found = next(_HERE.rglob("crypto.py"), None)
    if _found is None:
        raise FileNotFoundError(
            "Missing crypto.py, quantum.py, and scanner.py in the repository. "
            "Upload backend/app/ (or those 3 files) to GitHub."
        )
    sys.path.insert(0, str(_found.parent))
    from crypto import aes_gcm_decrypt, aes_gcm_encrypt, compare_pqc_vs_classical
    from quantum import VALID_SHOR_BASES, run_bb84, run_shor_n15
    from scanner import scan_target

st.set_page_config(page_title="Quantum-Shield", page_icon="🛡️", layout="wide")
st.title("Quantum-Shield")
st.caption(
    "Find Harvest-Now-Decrypt-Later (RSA/ECC) vulnerabilities across GitHub repos & live TLS domains, "
    "benchmark ML-KEM vs. RSA, and simulate BB84 with Eve attacks."
)

tab1, tab2, tab3 = st.tabs(
    [
        "1. Repo & Domain Scanner",
        "2. RSA vs. ML-KEM & Shor's Lab",
        "3. BB84 Simulator (Eve Attack)",
    ]
)

with tab1:
    mode = st.radio(
        "Scan Target",
        ["GitHub Repo", "Live Domain (TLS)", "Code / Config Snippet"],
        horizontal=True,
    )
    github_repo = None
    domain = None
    code = None
    filename = "auth_service.py"

    if mode == "GitHub Repo":
        github_repo = st.text_input("GitHub Repo (owner/repo or URL)", value="pallets/itsdangerous")
    elif mode == "Live Domain (TLS)":
        domain = st.text_input("Domain or HTTPS URL", value="github.com")
    else:
        filename = st.text_input("Filename", value="auth_service.py")
        code = st.text_area(
            "Code or TLS Config",
            height=180,
            value=(
                "from cryptography.hazmat.primitives.asymmetric import rsa, ec\n"
                "rsa_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)\n"
                "ec_key = ec.generate_private_key(ec.SECP256R1())\n"
                'JWT_ALGORITHM = "RS256"\n'
            ),
        )

    if st.button("Run Quantum Risk Scan", type="primary"):
        try:
            with st.spinner("Scanning target..."):
                res = scan_target(code=code, filename=filename, github_repo=github_repo, domain=domain)
            st.session_state["scan_res"] = res
        except Exception as exc:
            st.error(str(exc))

    if "scan_res" in st.session_state:
        res = st.session_state["scan_res"]
        if res["risk_score"] == 0:
            st.success(res["summary"])
        else:
            st.error(res["summary"])

        c1, c2, c3, c4 = st.columns(4)
        c1.metric("Quantum Risk Score", f"{res['risk_score']} / 100", res["risk_level"])
        c2.metric("Critical (Shor HNDL)", res["critical_count"])
        c3.metric("High Risk", res["high_count"])
        c4.metric("Medium (Grover)", res["medium_count"])

        info = res.get("target_info", {})
        if info.get("mode") == "domain":
            st.info(
                f"**{info['host']}** · TLS: `{info['tls_version']}` · Cipher: `{info['cipher_suite']}` · "
                f"Leaf Key: `{info['cert_public_key']}` · Sig: `{info['cert_signature_alg']}`"
            )
        elif info.get("mode") == "github":
            st.info(
                f"**{info['repo']}** (branch `{info['branch']}`, {info['language']}) · "
                f"Scanned {info['files_scanned']} file(s)"
            )

        for f in res["findings"]:
            with st.expander(f"[{f['severity']}] {f['file']}:{f['line']} — {f['algorithm']}", expanded=True):
                st.write(f"**Mitigation:** {f['replacement']}")
                st.caption(f["quantum_threat"])
                if f.get("patch_diff"):
                    st.code(f["patch_diff"], language="diff")

with tab2:
    st.subheader("Live Benchmark: RSA-2048 & ECDH-P256 vs. ML-KEM-768 (FIPS 203)")
    col_a, col_b = st.columns([3, 1])
    bench_text = col_a.text_input("Payload to Encrypt", value="Transfer $10M account=9941-secret")
    iterations = col_b.selectbox("Iterations", [1, 3, 5, 10], index=1)

    if st.button("Run RSA vs. ML-KEM Benchmark", type="primary"):
        with st.spinner("Benchmarking classical vs. post-quantum..."):
            st.session_state["bench_res"] = compare_pqc_vs_classical(bench_text, iterations=iterations)

    if "bench_res" in st.session_state:
        rows = st.session_state["bench_res"]["comparisons"]
        st.dataframe(rows, width="stretch")

    st.divider()
    st.subheader("Why RSA Breaks: Qiskit Shor's Algorithm (Factoring N = 15)")
    c_a, c_s = st.columns(2)
    base_a = c_a.selectbox("Coprime Base (a mod 15)", sorted(VALID_SHOR_BASES), index=2)
    shots = c_s.selectbox("Sampler Shots", [128, 256, 512, 1024], index=2)
    if st.button("Run Shor's Circuit (Qiskit)"):
        with st.spinner("Running Qiskit StatevectorSampler..."):
            st.session_state["shor_res"] = run_shor_n15(a=base_a, shots=shots)

    if "shor_res" in st.session_state:
        sr = st.session_state["shor_res"]
        m1, m2, m3 = st.columns(3)
        m1.metric("Modulus", f"N = {sr['N']}")
        m2.metric("Quantum Period", f"r = {sr['period_r']}")
        m3.metric("Factors Found", " × ".join(map(str, sr["factors"])) if sr["factors"] else "Retry")
        st.code(sr["circuit_diagram"], language="text")

with tab3:
    st.subheader("Interactive Qiskit BB84 Quantum Circuit Simulator")
    eve_on = st.toggle("EVE EAVESDROPPER ATTACK (Intercept-Resend)", value=False)
    s1, s2, s3 = st.columns(3)
    n_qubits = s1.slider("Qubits", 16, 128, 96, step=8)
    eve_pct = s2.slider("Eve Interception %", 20, 100, 100, step=10, disabled=not eve_on)
    noise_pct = s3.slider("Channel Noise %", 0, 20, 0, step=2)

    if st.button("Run BB84 Simulation", type="primary"):
        with st.spinner("Simulating BB84 quantum channel in Qiskit..."):
            st.session_state["bb84_res"] = run_bb84(
                num_qubits=n_qubits,
                eve_intercept_rate=(eve_pct / 100.0) if eve_on else 0.0,
                channel_noise=noise_pct / 100.0,
            )

    if "bb84_res" in st.session_state:
        br = st.session_state["bb84_res"]
        if br["secure"]:
            st.success(f"SHIELD ACTIVE (SECURE) — QBER {br['qber'] * 100:.1f}% ≤ {br['qber_threshold'] * 100:.0f}%")
        else:
            st.error(
                f"INTRUSION DETECTED (COMPROMISED) — QBER {br['qber'] * 100:.1f}% > "
                f"{br['qber_threshold'] * 100:.0f}% · Key Aborted"
            )

        k1, k2, k3 = st.columns(3)
        k1.metric("Sifted Key Bits", f"{br['sifted_length']} / {br['num_qubits']}")
        k2.metric("QBER", f"{br['qber'] * 100:.1f}%")
        k3.metric("Key Status", "Active (256-bit)" if br["key_hex"] else "Aborted")

        if br["key_hex"]:
            st.code(f"Derived AES-256 Key: {br['key_hex']}", language="text")
            vault_msg = st.text_input("Test AES-256-GCM Payload (QKD Key)", value="Quantum-safe API payload #42")
            if st.button("Encrypt & Verify Decrypt"):
                enc = aes_gcm_encrypt(vault_msg, br["key_hex"])
                dec = aes_gcm_decrypt(enc["nonce_hex"], enc["ciphertext_hex"], br["key_hex"])
                st.code(f"Nonce:      {enc['nonce_hex']}\nCiphertext: {enc['ciphertext_hex']}\nDecrypted:  {dec}")

        st.code(br["circuit_diagram"], language="text")
        st.dataframe(br["qubits"][:24], width="stretch")
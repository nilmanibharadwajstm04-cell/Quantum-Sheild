from fractions import Fraction
import hashlib
import math
import random
import secrets
import qiskit
from qiskit import ClassicalRegister, QuantumCircuit, QuantumRegister
from qiskit.primitives import StatevectorSampler

VALID_SHOR_BASES = {2, 4, 7, 8, 11, 13}


def _c_amod15(a: int, power: int):
    if a not in VALID_SHOR_BASES:
        raise ValueError(f"Base a must be one of {sorted(VALID_SHOR_BASES)}")
    u = QuantumCircuit(4)
    for _ in range(power):
        if a in (2, 13):
            u.swap(2, 3)
            u.swap(1, 2)
            u.swap(0, 1)
        elif a in (7, 8):
            u.swap(0, 1)
            u.swap(1, 2)
            u.swap(2, 3)
        elif a in (4, 11):
            u.swap(1, 3)
            u.swap(0, 2)
        if a in (7, 11, 13):
            for j in range(4):
                u.x(j)
    gate = u.to_gate()
    gate.name = f"{a}^{power} mod 15"
    return gate.control()


def _qft_dagger(n: int) -> QuantumCircuit:
    qc = QuantumCircuit(n)
    for qubit in range(n // 2):
        qc.swap(qubit, n - qubit - 1)
    for j in range(n):
        for m in range(j):
            qc.cp(-math.pi / (2 ** (j - m)), m, j)
        qc.h(j)
    qc.name = "QFT†"
    return qc


def run_shor_n15(a: int = 7, shots: int = 512) -> dict:
    if a not in VALID_SHOR_BASES:
        raise ValueError(f"Base a must be one of {sorted(VALID_SHOR_BASES)}")
    n_count = 4
    q_count = QuantumRegister(n_count, "count")
    q_work = QuantumRegister(4, "work")
    c_reg = ClassicalRegister(n_count, "c")
    qc = QuantumCircuit(q_count, q_work, c_reg)

    for q in range(n_count):
        qc.h(q_count[q])
    qc.x(q_work[0])

    for q in range(n_count):
        qc.append(_c_amod15(a, 2**q), [q_count[q], *q_work])

    qc.append(_qft_dagger(n_count), q_count)
    qc.measure(q_count, c_reg)

    sampler = StatevectorSampler()
    counts = sampler.run([qc], shots=shots).result()[0].data.c.get_counts()

    phases = []
    discovered_factors = None
    discovered_r = None
    for bitstr, count in sorted(counts.items(), key=lambda kv: kv[1], reverse=True):
        decimal = int(bitstr, 2)
        phase = decimal / (2**n_count)
        frac = Fraction(phase).limit_denominator(15)
        r = frac.denominator
        cand_factors = None
        if r > 0 and r % 2 == 0 and pow(a, r // 2, 15) != 14:
            f1 = math.gcd(pow(a, r // 2) - 1, 15)
            f2 = math.gcd(pow(a, r // 2) + 1, 15)
            pair = sorted({f for f in (f1, f2) if 1 < f < 15})
            if len(pair) == 2:
                cand_factors = pair
                if discovered_factors is None:
                    discovered_factors = pair
                    discovered_r = r
        phases.append(
            {
                "bitstring": bitstr,
                "count": count,
                "probability": round(count / shots, 4),
                "phase": round(phase, 4),
                "candidate_r": r,
                "factors": cand_factors,
            }
        )

    return {
        "N": 15,
        "a": a,
        "shots": shots,
        "qiskit_version": qiskit.__version__,
        "period_r": discovered_r,
        "factors": discovered_factors,
        "phases": phases,
        "circuit_diagram": str(qc.draw(output="text", fold=100)),
    }


def _prepare_qubit(bit: int, basis: str) -> QuantumCircuit:
    qc = QuantumCircuit(1, 1)
    if bit == 1:
        qc.x(0)
    if basis == "X":
        qc.h(0)
    return qc


def _measure_qubit_batch(circuits: list[QuantumCircuit], bases: list[str]) -> list[int]:
    meas_circuits = []
    for qc, basis in zip(circuits, bases):
        c = qc.copy()
        if basis == "X":
            c.h(0)
        c.measure(0, 0)
        meas_circuits.append(c)

    sampler = StatevectorSampler()
    results = sampler.run(meas_circuits, shots=1).result()
    bits = []
    for res in results:
        counts = res.data.c.get_counts()
        bits.append(int(next(iter(counts.keys()))))
    return bits


def run_bb84(
    num_qubits: int = 32,
    eve_intercept_rate: float = 0.0,
    channel_noise: float = 0.0,
    qber_threshold: float = 0.11,
) -> dict:
    rng = random.SystemRandom()
    alice_bits = [secrets.randbelow(2) for _ in range(num_qubits)]
    alice_bases = [rng.choice(["Z", "X"]) for _ in range(num_qubits)]
    bob_bases = [rng.choice(["Z", "X"]) for _ in range(num_qubits)]

    circuits = [_prepare_qubit(b, basis) for b, basis in zip(alice_bits, alice_bases)]

    # Simulate Eve intercept-resend in Qiskit
    eve_flags = [rng.random() < eve_intercept_rate for _ in range(num_qubits)]
    eve_bases: list[str | None] = [
        rng.choice(["Z", "X"]) if flag else None for flag in eve_flags
    ]
    intercepted_indices = [i for i, flag in enumerate(eve_flags) if flag]
    if intercepted_indices:
        eve_meas_bits = _measure_qubit_batch(
            [circuits[i] for i in intercepted_indices],
            [eve_bases[i] for i in intercepted_indices],  # type: ignore[misc]
        )
        for idx, eve_bit in zip(intercepted_indices, eve_meas_bits):
            circuits[idx] = _prepare_qubit(eve_bit, eve_bases[idx])  # type: ignore[arg-type]

    # Simulate bit-flip channel noise
    if channel_noise > 0:
        for qc in circuits:
            if rng.random() < channel_noise:
                qc.x(0)

    # Preview diagram of first qubit circuit before measurement + Bob's basis gate
    preview_qc = circuits[0].copy()
    if bob_bases[0] == "X":
        preview_qc.h(0)
    preview_qc.measure(0, 0)
    circuit_diagram = str(preview_qc.draw(output="text", fold=80))

    bob_bits = _measure_qubit_batch(circuits, bob_bases)

    trace = []
    sifted_bits = []
    error_count = 0
    for i in range(num_qubits):
        match = alice_bases[i] == bob_bases[i]
        err = match and (alice_bits[i] != bob_bits[i])
        if match:
            sifted_bits.append(str(alice_bits[i]))
            if err:
                error_count += 1
        trace.append(
            {
                "index": i,
                "alice_bit": alice_bits[i],
                "alice_basis": alice_bases[i],
                "eve_intercepted": eve_flags[i],
                "eve_basis": eve_bases[i],
                "bob_basis": bob_bases[i],
                "bob_bit": bob_bits[i],
                "basis_match": match,
                "error": err,
            }
        )

    sifted_len = len(sifted_bits)
    qber = (error_count / sifted_len) if sifted_len > 0 else 1.0
    secure = sifted_len > 0 and qber <= qber_threshold
    key_hex = hashlib.sha256("".join(sifted_bits).encode("utf-8")).hexdigest() if secure else None

    return {
        "qiskit_version": qiskit.__version__,
        "num_qubits": num_qubits,
        "sifted_length": sifted_len,
        "error_count": error_count,
        "qber": round(qber, 4),
        "qber_threshold": qber_threshold,
        "secure": secure,
        "status": "SECURE" if secure else "COMPROMISED",
        "key_hex": key_hex,
        "circuit_diagram": circuit_diagram,
        "qubits": trace,
    }

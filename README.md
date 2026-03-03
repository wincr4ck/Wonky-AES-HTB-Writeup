# Wonky AES — Hack The Box Crypto Challenge Writeup

**Name:** Wonky AES  
**Category:** Crypto  
**Difficulty:** Insane  
**Target:** `154.57.164.65:31518`  
**Flag:** `HTB{d1d_y0u_kn0w_ab0ut_PQ_DF4?!}`

---

## Table of Contents

1. [Challenge Description](#1-challenge-description)
2. [Background Theory — AES-128 Internals](#2-background-theory--aes-128-internals)
3. [Background Theory — Differential Fault Analysis (DFA)](#3-background-theory--differential-fault-analysis-dfa)
4. [Challenge Source Code Analysis](#4-challenge-source-code-analysis)
5. [Exploit Strategy](#5-exploit-strategy)
6. [Exploit Script — Full Code Walkthrough](#6-exploit-script--full-code-walkthrough)
7. [Running the Exploit](#7-running-the-exploit)
8. [Result](#8-result)
9. [Flag Meaning](#9-flag-meaning)

---

## 1. Challenge Description

> *"I've got an AES encryptor but unfortunately the functionality seems to be a tad bit wonky. Surely that won't affect its security, right?"*

We are given the C source code for a network service that:
- Generates a **random AES-128 key** on each connection.
- Lets us encrypt as many random plaintexts as we want.
- For each encryption, it outputs both the **correct ciphertext** and a **faulty ciphertext** (with a random single-byte fault injected).
- When we decline further encryptions, it encrypts the flag with the same key and prints it.

Our goal: **recover the secret key** while the connection is still alive, then decrypt the flag.

---

## 2. Background Theory — AES-128 Internals

### 2.1 How AES-128 Works

AES (Advanced Encryption Standard) is a symmetric block cipher that operates on 128-bit (16-byte) blocks. AES-128 uses a 128-bit key and performs **10 rounds** of transformations.

The 16 bytes of plaintext are arranged in a **4×4 state matrix** (column-major order):

```
State = | s0  s4  s8   s12 |
        | s1  s5  s9   s13 |
        | s2  s6  s10  s14 |
        | s3  s7  s11  s15 |
```

### 2.2 The Four Round Operations

Each of the first 9 rounds (rounds 1–9) applies these four operations in order:

#### SubBytes
Each byte of the state is substituted using a fixed 256-entry lookup table called the **S-Box**. This provides non-linearity to the cipher.

```
state[i][j] = S-Box[state[i][j]]
```

#### ShiftRows
Rows of the state are shifted cyclically to the left:
- Row 0: no shift
- Row 1: shift left by 1
- Row 2: shift left by 2
- Row 3: shift left by 3

This ensures bytes from one column get spread across all four columns.

#### MixColumns
Each column is treated as a polynomial over GF(2⁸) and multiplied by a fixed polynomial. This mixes bytes **within each column** using Galois Field arithmetic:

```
| 2  3  1  1 |   | s0 |   | s0' |
| 1  2  3  1 | × | s1 | = | s1' |
| 1  1  2  3 |   | s2 |   | s2' |
| 3  1  1  2 |   | s3 |   | s3' |
```

The multiplication is done in GF(2⁸) with the irreducible polynomial x⁸ + x⁴ + x³ + x + 1 (0x11B). Key helpers:
- **gmul2(x)**: Multiply by 2 in GF(2⁸) — left shift by 1, XOR with 0x1B if the high bit was set.
- **gmul3(x)**: `gmul2(x) XOR x`

#### AddRoundKey
Each byte of the state is XORed with the corresponding byte of the round key. The round keys are derived from the master key using the **Key Expansion** algorithm.

### 2.3 Round 10 — The Final Round

The final round (round 10) is special — it **omits MixColumns**:

```
SubBytes → ShiftRows → AddRoundKey
```

This detail is critical for the DFA attack.

### 2.4 Key Expansion (Key Schedule)

The 128-bit master key is expanded into 11 round keys (K₀ through K₁₀), each 128 bits. The expansion uses:
- **RotWord**: Rotate a 4-byte word left by 1 byte.
- **SubWord**: Apply the S-Box to each byte of the word.
- **Rcon**: Round constants (powers of 2 in GF(2⁸)).

The relationship between consecutive round keys:

```
W[i] = W[i-4] XOR T(W[i-1])     (when i % 4 == 0)
W[i] = W[i-4] XOR W[i-1]         (otherwise)
```

Where T includes RotWord, SubWord, and XOR with Rcon. This is **reversible** — knowing K₁₀ lets us compute K₉, K₈, ..., K₀ (the master key).

---

## 3. Background Theory — Differential Fault Analysis (DFA)

### 3.1 What is DFA?

Differential Fault Analysis is a **side-channel attack** that exploits intentional or accidental hardware faults during cryptographic operations. Unlike brute-force attacks on the math, DFA attacks the **physical implementation**.

The seminal paper is *"Differential Fault Analysis of the Advanced Encryption Standard using a Single Fault"* by Piret and Quisquater (2003).

### 3.2 The Fault Model

For this attack, we assume:
- A **single random byte fault** (value `f`, unknown) is XORed into the AES state.
- The fault occurs in **round 9**, specifically **after SubBytes and ShiftRows but before MixColumns**.
- We can obtain both the **correct ciphertext** C and the **faulty ciphertext** C' for the same plaintext.

### 3.3 How the Fault Propagates

When a single byte is faulted in round 9 before MixColumns:

1. **MixColumns** in round 9 spreads this 1-byte fault to **4 bytes** in the same column.
2. **SubBytes** in round 10 applies a non-linear transformation to all 4 faulted bytes.
3. **ShiftRows** in round 10 redistributes these 4 bytes across the state.
4. **AddRoundKey** in round 10 XORs with K₁₀.

Because of ShiftRows, the 4 faulted bytes in the ciphertext follow a specific pattern based on which column was originally faulted. These patterns form **diagnostic groups**:

| Fault in Column | Affected Ciphertext Byte Indices |
|:---|:---|
| Column 0 | 0, 13, 10, 7 |
| Column 1 | 4, 1, 14, 11 |
| Column 2 | 8, 5, 2, 15 |
| Column 3 | 12, 9, 6, 3 |

### 3.4 Recovering K₁₀

For each (C, C') pair, we compute `D = C XOR C'`. The non-zero positions of D tell us which group was hit. Then, for each possible fault value `f` (1–255):

The MixColumns matrix tells us the expected **differential pattern** after the fault propagates through MixColumns:

```
Column 0 of MixColumns matrix: [2f, f, f, 3f]  (in GF(2⁸))
```

But since the fault could have been in any row of the column, there are 4 possible rotations of this pattern.

For each pattern, we check: for which key byte values `k` does the following hold?

```
InvSBox(C[idx] XOR k) XOR InvSBox(C'[idx] XOR k) == expected_pattern[i]
```

This constrains the possible values of K₁₀ at each position. With enough (C, C') pairs, the candidate sets shrink to **exactly one value per byte**, uniquely determining K₁₀.

### 3.5 Why 1000 Traces?

Each trace constrains 4 of the 16 key bytes (one group). With random fault positions, you need enough traces hitting each of the 4 groups multiple times to eliminate all false positives. Empirically, **~1000 traces** reliably yield a unique solution.

---

## 4. Challenge Source Code Analysis

### 4.1 File Structure

```
src/
├── aes.c          # Standard AES implementation (tiny-AES-c library)
├── aes.h          # AES header with configuration defines
├── enc_fault.c    # Main challenge program with fault injection
└── Makefile       # Build configuration
```

### 4.2 `enc_fault.c` — The Vulnerable Service

This is the core challenge file. Here's the complete annotated analysis:

```c
// Key generation — fresh random key every connection
GetRand(Key, AES_KEYLEN);      // 16 random bytes from /dev/urandom
KeyExpansion(Round, Key);       // Expand into 11 round keys

while (!end) {
    end = !ShouldEnc();         // Ask "Encrypt once? (y/n): "
    if (!end) {
        GetRand(plain, AES_KEYLEN);  // Random 16-byte plaintext

        // CORRECT encryption
        memcpy(buf, plain, sizeof(plain));
        Cipher((state_t*)buf, Round);
        // Print correct ciphertext

        // FAULTY encryption (same plaintext!)
        memcpy(buf, plain, sizeof(plain));
        GetRand(&fault, 1);          // Random fault VALUE (0-255)
        GetRand(&fault_pos, 1);      // Random fault POSITION
        fault_pos %= sizeof(state_t); // Position 0-15

        CipherFault((state_t*)buf, Round, true, fault_pos, fault);
        // Print faulty ciphertext
    }
}

// After declining, encrypt and print the flag
```

**Key observations:**
- Same key for the entire session — we must crack it **while connected**.
- Both correct AND faulty ciphertexts are given for the same plaintext.
- The fault value AND position are both random and unknown to us.

### 4.3 `aes.c` — The Fault Injection Point

The critical function is `CipherFault`:

```c
void CipherFault(state_t* state, const uint8_t* RoundKey,
                 bool is_fault, int pos, uint8_t fault) {
    uint8_t round = 0;
    AddRoundKey(0, state, RoundKey);    // Initial key addition

    for (round = 1; ; ++round) {
        SubBytes(state);
        ShiftRows(state);
        if (round == Nr) break;          // Round 10: skip MixColumns

        // THE FAULT: Injected in round 9, AFTER ShiftRows, BEFORE MixColumns
        if (is_fault && round == Nr - 1) {       // round == 9
            (*state)[pos % 4][pos / 4] ^= fault; // XOR fault into one byte
        }

        MixColumns(state);
        AddRoundKey(round, state, RoundKey);
    }
    AddRoundKey(Nr, state, RoundKey);   // Final key addition
}
```

**The vulnerability:** The fault XOR happens at `round == 9`, between ShiftRows and MixColumns. This is the exact fault model required for the Piret-Quisquater DFA attack. The fault is a single byte XOR at a random position in the 4×4 state matrix.

The `Cipher` function is simply a wrapper:
```c
void Cipher(state_t* state, const uint8_t* RoundKey) {
    CipherFault(state, RoundKey, false, 0, 0x0);  // No fault
}
```

---

## 5. Exploit Strategy

The attack proceeds in 5 automated phases within a single connection:

```mermaid
flowchart TD
    A["1. Connect to server"] --> B["2. Collect 1000 pairs of<br/>(Correct, Faulty) ciphertexts"]
    B --> C["3. DFA: Recover Round 10 key K₁₀"]
    C --> D["4. Reverse Key Schedule → Master Key K₀"]
    D --> E["5. Decline encryption, get encrypted flag,<br/>decrypt with K₀"]
```

**Why single-session?** The key is regenerated per connection. We must collect data AND crack the key without disconnecting.

---

## 6. Exploit Script — Full Code Walkthrough

### 6.1 Overview

The exploit is a single Python file using raw sockets (to avoid dependency issues on Windows) and `pycryptodome` for the final decryption.

### 6.2 AES Constants

```python
sbox = [0x63, 0x7c, 0x77, ...]   # Forward S-Box (256 entries)
rsbox = [0x52, 0x09, 0x6a, ...]  # Inverse S-Box (256 entries)
Rcon = [0x8d, 0x01, 0x02, ...]   # Round constants (11 entries)
```

These are the standard AES lookup tables, copied from the specification. The exploit needs both forward and inverse S-Boxes:
- **rsbox** (Inverse S-Box) is used during the DFA analysis to "undo" SubBytes on the ciphertexts.
- **sbox** (Forward S-Box) is used during the reverse key schedule.

### 6.3 GF(2⁸) Multiplication Helpers

```python
def gmul2(x):
    return ((x << 1) ^ 0x1b) & 0xFF if (x & 0x80) else x << 1

def gmul3(x):
    return gmul2(x) ^ x
```

These implement multiplication in the Galois Field GF(2⁸):
- **gmul2(x)**: Multiply by 2 — shift left by 1. If the high bit (0x80) overflows, reduce modulo the AES polynomial by XORing with 0x1B.
- **gmul3(x)**: Multiply by 3 = 2·x ⊕ x (since 3 = 2 + 1 in GF(2⁸)).

These correspond to the coefficients in the MixColumns matrix: {1, 2, 3}.

### 6.4 DFA Solver — `recover_round10_key(traces)`

This is the heart of the exploit.

#### Step 1: Define the Diagnostic Groups

```python
groups = [[0, 13, 10, 7], [4, 1, 14, 11], [8, 5, 2, 15], [12, 9, 6, 3]]
```

These are the 4 groups of ciphertext byte indices that get affected together when a fault hits a particular column. They correspond to the ShiftRows permutation applied after the fault.

#### Step 2: Initialize Candidate Sets

```python
key_candidates = [set(range(256)) for _ in range(16)]
```

Initially, each of the 16 key bytes could be any value 0–255. We'll narrow these down.

#### Step 3: For Each Trace, Identify the Affected Group

```python
for C, D in traces:
    diff = [c ^ d for c, d in zip(C, D)]
    active_indices = [i for i, x in enumerate(diff) if x != 0]
```

XOR the correct and faulty ciphertexts. Non-zero positions tell us which group was hit.

```python
    target_group = None
    for g in groups:
        if all(idx in g for idx in active_indices):
            target_group = g
            break
    if target_group is None: continue   # Discard if pattern doesn't match
```

We match the active indices to one of our 4 groups. If the fault somehow doesn't fit a known group, we skip this trace.

#### Step 4: Enumerate Possible Fault Values and Patterns

```python
    for f in range(1, 256):
        mc_patterns = [
            [gmul2(f), f, f, gmul3(f)],
            [gmul3(f), gmul2(f), f, f],
            [f, gmul3(f), gmul2(f), f],
            [f, f, gmul3(f), gmul2(f)]
        ]
```

For each potential fault value `f`, compute the 4 possible differential patterns (one per row the fault could have been in). These patterns come from the MixColumns matrix — depending on which row of the column the fault landed, the pattern rotates.

#### Step 5: For Each Pattern, Find Valid Key Bytes

```python
        for pattern in mc_patterns:
            row_k_matches = [set() for _ in range(4)]
            for i in range(4):
                idx = target_group[i]
                for k in range(256):
                    if (rsbox[C[idx] ^ k] ^ rsbox[D[idx] ^ k]) == pattern[i]:
                        row_k_matches[i].add(k)
```

For each byte position in the group, try all 256 possible key byte values `k`. The key byte is valid if:

```
InvSBox(C[idx] ⊕ k) ⊕ InvSBox(C'[idx] ⊕ k) == expected_differential
```

This works because the last round of AES is:
```
ciphertext_byte = SBox(shifted_state_byte) ⊕ K₁₀_byte
```

So `InvSBox(ciphertext_byte ⊕ K₁₀_byte)` gives us back the pre-SubBytes state. If we do this for both C and C', the difference should equal the differential that MixColumns produced from the fault.

#### Step 6: Intersect to Narrow Candidates

```python
    for i in range(4):
        if group_candidates[i]:
            key_candidates[target_group[i]].intersection_update(group_candidates[i])
```

Each trace adds constraints. We intersect the new candidates with the existing set. Over many traces, the sets converge to exactly 1 candidate per byte.

#### Step 7: Extract the Key

```python
    final_key = []
    for i in range(16):
        cands = list(key_candidates[i])
        if len(cands) != 1:
            return None   # Not enough data
        final_key.append(cands[0])
    return bytes(final_key)
```

### 6.5 Reverse Key Schedule — `rev_key_schedule(k10)`

Given K₁₀ (16 bytes), we reverse the AES key expansion to recover K₀ (the master key).

```python
def rev_key_schedule(k10):
    words = [0] * 44
    for i in range(4):
        words[40+i] = int.from_bytes(k10[i*4:(i+1)*4], 'big')
```

Place K₁₀ as words 40–43 (the last 4 words of the expanded key schedule).

```python
    for i in range(9, -1, -1):
        k0, k1, k2, k3 = words[(i+1)*4 : (i+2)*4]
        pk3 = k3 ^ k2
        pk2 = k2 ^ k1
        pk1 = k1 ^ k0
```

For words that aren't at a multiple of 4 (i.e., `j % 4 != 0`), the expansion was simply `W[j] = W[j-4] XOR W[j-1]`. So the inverse is `W[j-4] = W[j] XOR W[j-1]`.

```python
        rot = ((pk3 << 8) & 0xFFFFFFFF) | (pk3 >> 24)
        sub = (sbox[(rot >> 24) & 0xFF] << 24) | ...
        xor_part = sub ^ (Rcon[i + 1] << 24)
        pk0 = k0 ^ xor_part
```

For the first word of each round key (`j % 4 == 0`), we must undo the transform T: RotWord, SubWord, and XOR with Rcon.

```python
    return b"".join(long_to_bytes(w, 4) for w in words[:4])
```

Words 0–3 form the original master key.

### 6.6 Network Communication — `main()`

```python
s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
s.connect((HOST, PORT))
```

Connect to the challenge server using raw Python sockets.

```python
# Collect 1000 traces
for i in range(1000):
    recvuntil(b"(y/n): ")
    sendline(b"y")
    recvuntil(b"Correct encryption: ")
    c = bytes.fromhex(c_line.strip().decode())
    recvuntil(b"Faulty encryption:  ")
    f = bytes.fromhex(f_line.strip().decode())
    if c != f: traces.append((c, f))
```

For each iteration, send "y" to request another encryption, parse the correct and faulty ciphertexts (printed as hex strings), and store valid pairs (where the ciphertexts actually differ).

```python
# Recover key
k10 = recover_round10_key(traces)
master_key = rev_key_schedule(k10)

# Get and decrypt the flag
recvuntil(b"(y/n): ")
sendline(b"n")                             # Decline further encryption
recvuntil(b"Flag encrypted: ")
flag_enc = bytes.fromhex(...)
cipher = AES.new(master_key, AES.MODE_ECB)
flag = cipher.decrypt(flag_enc)
print(f"FLAG: {flag.decode(errors='ignore')}")
```

Send "n" to trigger the flag encryption, receive the encrypted flag, and decrypt it using the recovered master key with AES-ECB.

---

## 7. Running the Exploit

### Prerequisites

```bash
pip install pycryptodome
```

### Execution

```bash
python exploit.py
```

The script takes approximately 5–10 minutes to collect 1000 traces (network latency is the bottleneck). The DFA analysis phase takes another minute or two.

---

## 8. Result

```
[*] Collecting data (1000 iterations)...
    Trace 0/1000...
    Trace 10/1000...
    ...
    Trace 990/1000...
[*] Collected 997 valid traces. Cracking the key...
[+] Round 10 Key: cb58bc2a4acadf2cbc1c0524c5839cd2
[+] Master Key:   e26bf871f129f328211913ff1a32d3e0

FLAG: HTB{d1d_y0u_kn0w_ab0ut_PQ_DF4?!}
```

---

## 9. Flag Meaning

The flag `HTB{d1d_y0u_kn0w_ab0ut_PQ_DF4?!}` contains a clever joke:

- **PQ** = **Post-Quantum** Cryptography — the next generation of algorithms (Kyber, Dilithium, etc.) designed to resist quantum computing attacks. The entire cryptography community is focused on mathematical security against quantum threats.
- **DFA** = **Differential Fault Analysis** — the attack we just used. It doesn't target the mathematics at all; it targets the physical implementation by inducing faults.

**The irony:** Even the most mathematically secure post-quantum algorithms can be broken by DFA if the hardware doesn't have proper fault protection. No matter how perfect your math is, if your chip glitches at the right moment, the key leaks.

---

*Writeup by: HTB Challenge Solver — Wonky AES (Insane Crypto)*

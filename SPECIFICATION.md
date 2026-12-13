# SPB Cryptographic Hash Family and SPB1 Authenticated Encoding Specification

**Author:** Hassan Alimamaghani  
**Version:** 1.0.1  
**Date:** 2026-12-13  
**Status:** Technical Specification  
**Organization:** https://github.com/SpCoreProject  

---

## 1. Scope and Overview

This specification defines the **SPB** family of cryptographic hash functions—`SPB128`, `SPB192`, `SPB256`, `SPB288`, `SPB384`, and `SPB512`—together with **SPB1**, an authenticated symmetric encoding construction based on `SPB512`.

The SPB hash family is partitioned into two word-width subfamilies:

- **32-bit subfamily** (`SPB128`, `SPB192`, `SPB256`, `SPB288`): operates on 32-bit unsigned words over 768-bit (96-byte) message blocks with a 384-bit compression state and a 768-bit auxiliary mixing array.
- **64-bit subfamily** (`SPB384`, `SPB512`): operates on 64-bit unsigned words over 1536-bit (192-byte) message blocks with a 768-bit compression state and a 1536-bit auxiliary mixing array.

Each message block is absorbed into the 24-word mixing array (`Angels`) and then processed through 38 rounds of an Add-Rotate-XOR (ARX) three-lane shift-register compression function driven by 114 fixed round constants. All variants produce fixed-length digests and are specified at the byte and bit level to guarantee identical outputs across implementations in C#, C++, SQL Server CLR, and other languages.

---

## 2. Notation and Algebraic Preliminaries

Let $w \in \{32, 64\}$ be the word width in bits, and let $\mathbb{Z}_{2^w} = \{0, 1, \dots, 2^w - 1\}$ denote the ring of unsigned $w$-bit integers.

- **Text Encoding:** Any character string input is encoded as a sequence of bytes using **UTF-8** prior to hashing or key derivation.
- **Byte Order:** All multi-byte integers are serialized and parsed in **big-endian** order (most significant byte first).
- **Modular Addition:** $a + b$ denotes $(a + b) \bmod 2^w$ for $a, b \in \mathbb{Z}_{2^w}$.
- **Bitwise XOR:** $a \oplus b$ denotes bitwise exclusive-OR of $w$-bit words (or equal-length byte strings).
- **Bitwise OR:** $a \lor b$ denotes bitwise inclusive-OR.
- **Concatenation:** $X \parallel Y$ denotes concatenation of byte strings or bit strings.
- **Circular Left Rotation:** For $x \in \mathbb{Z}_{2^w}$ and $0 \le r < w$:

$$\operatorname{ROTL}_w(x, r) = \left((x \ll r) \bmod 2^w\right) \lor (x \gg (w - r))$$

- **Big-Endian Integer Encoding:** $\operatorname{BE}_{64}(n)$ denotes the 8-byte big-endian representation of $n \in \mathbb{Z}_{2^{64}}$:

$$\operatorname{BE}_{64}(n) = \left( \lfloor n / 2^{56} \rfloor \bmod 256,\; \lfloor n / 2^{48} \rfloor \bmod 256,\; \dots,\; n \bmod 256 \right)$$

- **Big-Endian Word Parsing:** Given a byte array $P$ and byte offset $o$, a $w$-bit word ($s = w / 8$ bytes) is decoded as:

$$\operatorname{LoadBE}_w(P, o) = \sum_{j=0}^{s-1} P[o + j] \cdot 2^{8(s - 1 - j)}$$

- **Digest Formatting:** Output words are serialized in big-endian order as fixed-width uppercase hexadecimal strings (`0`–`9`, `A`–`F`), zero-padded to $w / 4$ hex characters per word.

---

## 3. Family Parameters

| Variant | Word Size ($w$) | Block Size ($B$) | Pad Target ($P$) | Length Field ($L$) | Internal State ($e_{1..12}$) | Mixing Array (`Angels`) | Rounds / Block | Output Digest |
| :--- | :---: | :---: | :---: | :---: | :---: | :---: | :---: | :---: |
| `SPB128` | 32 bits | 768 bits (96 B) | 704 bits (88 B) | 64 bits (8 B) | 384 bits (12 words) | 768 bits (24 words) | 38 | 128 bits (32 hex) |
| `SPB192` | 32 bits | 768 bits (96 B) | 704 bits (88 B) | 64 bits (8 B) | 384 bits (12 words) | 768 bits (24 words) | 38 | 192 bits (48 hex) |
| `SPB256` | 32 bits | 768 bits (96 B) | 704 bits (88 B) | 64 bits (8 B) | 384 bits (12 words) | 768 bits (24 words) | 38 | 256 bits (64 hex) |
| `SPB288` | 32 bits | 768 bits (96 B) | 704 bits (88 B) | 64 bits (8 B) | 384 bits (12 words) | 768 bits (24 words) | 38 | 288 bits (72 hex) |
| `SPB384` | 64 bits | 1536 bits (192 B) | 1408 bits (176 B) | 128 bits (16 B) | 768 bits (12 words) | 1536 bits (24 words) | 38 | 384 bits (96 hex) |
| `SPB512` | 64 bits | 1536 bits (192 B) | 1408 bits (176 B) | 128 bits (16 B) | 768 bits (12 words) | 1536 bits (24 words) | 38 | 512 bits (128 hex) |

---

## 4. Constants

All constants below are immutable per invocation.

### 4.1 32-Bit Subfamily (`SPB128`, `SPB192`, `SPB256`, `SPB288`)

Length-offset constant (`GodKey`):

```text
GodKey_32 = 0x300AE7F5
```

Initial compression state $E^{(0)} = (e_1, \dots, e_{12})$:

```text
e1  = 0x76662797   e2  = 0xA2F0528E   e3  = 0x2E9A9A9C   e4  = 0x663085B9
e5  = 0xED51D495   e6  = 0x6F4DBBAC   e7  = 0x7D43ADBE   e8  = 0xB6A6A797
e9  = 0xED51D495   e10 = 0xB6A6A797   e11 = 0x2630D28E   e12 = 0xAF43ADC1
```

Initial mixing array $A^{(0)} = (A_0, \dots, A_{23})$ (`Angels`):

```text
0x40079CB5, 0x084DD54F, 0xB74D07D9, 0xAF4D84B7, 0x19218496, 0x2811AD87,
0xAD4DD4A1, 0xA80D9D94, 0x3587D960, 0xB0078E69, 0xB00D84CC, 0x058F9031,
0x280DA810, 0x058FA3C8, 0xAE9A7407, 0x2551AD8F, 0x374DBF7A, 0x258FA186,
0x8741D3E3, 0xA312D4F0, 0xF8189A87, 0xB5DABDD3, 0x264FBDD3, 0x9BDABDD3
```

Round constants $K_0, \dots, K_{113}$ (`key`):

```text
0x374D07E4, 0xA697DC04, 0x26811752, 0xA89107E4, 0x255107E4, 0x738EDC04,
0x680D07E4, 0x738EDC04, 0x380DDC04, 0x088BE8EA, 0xAD473E42, 0x2911ACEA,
0x800D07E4, 0x3F4D0755, 0x380AE804, 0xA61107E4, 0x255107E4, 0x3306FBE4,
0x2E90A0AC, 0x259249E2, 0x738EDC04, 0x380AE804, 0x260AE804, 0xAB0DDC04,
0x374D07E4, 0x2B0D07E4, 0xAB0FFBE4, 0x068D07E4, 0xB00CDC04, 0x380CDC04,
0x2551A643, 0x0006E804, 0x680D07E4, 0x802B04FB, 0xA75199AD, 0x25904500,
0xAD5107E4, 0x2D920DDD, 0xA80FFBE4, 0x3F4D8F00, 0xB007BAD4, 0x2617DC04,
0xB006E804, 0x380AE804, 0xA80D07E4, 0x680D07E4, 0xED51D495, 0x3746E804,
0x380AE804, 0x2D9245F6, 0x281107E4, 0xA58EDC04, 0xA60AE804, 0xB80FFBE4,
0x800D07E4, 0x281107E4, 0x375107E4, 0x260AE804, 0x374AE804, 0x3006FBE4,
0xA806FBE4, 0xB605FBE4, 0x300CDC04, 0x2686E804, 0xA58EDC04, 0x280D07E4,
0x300CDC04, 0xB80DDC04, 0x375107E4, 0x261107E4, 0xAE44F50C, 0xB617DC04,
0x254AE804, 0x255107E4, 0x0843CC04, 0x080CDC04, 0x255107E4, 0xA60AE804,
0xA61107E4, 0xA74B279F, 0x273EB7E4, 0x080CDC04, 0x261107E4, 0x080CDC04,
0xB81107E4, 0xAF5107E4, 0x680D07E4, 0x280D07E4, 0x3806E804, 0xA817DC04,
0x2605FBE4, 0x8821CC04, 0xAE1107E4, 0x2B0D07E4, 0x2443CC04, 0xB00CDC04,
0x080D07E4, 0x2F41CC04, 0xA80DDC04, 0xA74D07E4, 0x080D07E4, 0x273EB7E4,
0xA74D07E4, 0xAD84FBE4, 0x673CCC04, 0x2807C009, 0x255107E4, 0x330CDC04,
0x884D07E4, 0xA89107E4, 0x255107E4, 0x260AE804, 0x280CDC04, 0xA61107E4
```

### 4.2 64-Bit Subfamily (`SPB384`, `SPB512`)

Length-offset constant (`GodKey`):

```text
GodKey_64 = 0xB2A711ACF336A8E2
```

Initial compression state $E^{(0)} = (e_1, \dots, e_{12})$:

```text
e1  = 0xC9C47481EA967B9B   e2  = 0x4BC4748350704D19   e3  = 0xAAECB4835079F4F6
e4  = 0xD9FE76A2CCAE78E2   e5  = 0xA95731C78331353B   e6  = 0xD1F739C6B8157E27
e7  = 0xFA4B72F32180355A   e8  = 0xA4B5206204967C69   e9  = 0xA95780332B31353B
e10 = 0xCEE2BD4CF4967C69   e11 = 0x5523B142AA704A4B   e12 = 0xF9E5F34C6F7CE278
```

Initial mixing array $A^{(0)} = (A_0, \dots, A_{23})$ (`Angels`):

```text
0xCCB5CD01E2A374AB, 0xC118E3516E7B8CB8, 0xD8B2998FB82BD850, 0xD918E458E4E49C48,
0x1249934C6F8D7AD7, 0xC61F36FAE00874FA, 0xBE1A934C6F8A8AE8, 0x0D1A934B294C8948,
0x8E96DA7E59BA5D79, 0x78097482DF9F6891, 0xB7B9D481E9E1C951, 0x64B1CD04D060F841,
0x0D1A948361AB6C08, 0x50BE9A1A13F2F941, 0x66CCF34A1AC6EC86, 0x18B9D482DF762A73,
0x788A47633A198D91, 0x0D6400E7EB937E1C, 0x93E5F484C6BAF0FB, 0xD35D134A192DA458,
0x1246E7634CFB3666, 0xFF649B8BA22EC93D, 0x6983F7A7A232D9D5, 0xF3148EB3A22EC193
```

Round constants $K_0, \dots, K_{113}$ (`key`):

```text
0x494A4313C75417D1, 0xF627BBF7C15BC36D, 0x687F7430C19BAC98, 0x468C24F9CD53E761,
0x6D18DB23C753E643, 0x92BDCAB5C35BD873, 0x62785B55C35BD873, 0x92835B95C35BD873,
0x9404BCBBC15BC50C, 0x53485358B135F781, 0x9CC4734B91360127, 0x411C9358B135F40B,
0x3C1CBBBE9D5BC4B9, 0xD915BE062DFFB498, 0xB9F07FC69D5BCEF7, 0x203CBB129D53E760,
0x5BB59B55C35BC793, 0x81B829869D56E35B, 0x955D134C6D1EEC06, 0x2DC47482934B53D9,
0x937DA883B75BD873, 0x5349F4829D5BCEF7, 0xFF4C70ED7353E671, 0xA83EFFC69D53E6AE,
0x33527991C35417D0, 0x1B785B55C354162B, 0x37B9BB129D53E761, 0x4766E8569D540AD3,
0x89DEE8D7C1540C52, 0x325565169D5BC389, 0x6D1F2A34A1050E73, 0xBBE597DFC15BC4D8,
0xF5A91951C35BD860, 0x80C47483624128F1, 0x341A934A171A2B41, 0x2DC47358B16A3C79,
0x7CB2FB95C354169B, 0x2DC47481FD635931, 0x0AD35FC69D5BC1DB, 0x361A934A882F7598,
0xD4AB334A09A252B8, 0x1E08194FB75416FB, 0x16C74BF9BD5BC1DA, 0xB3FD7855735BCDA2,
0x5A7F1557B75BCEB4, 0xF593F991C35BD860, 0xA8B9D34C6D31353B, 0x6A8FF7B69D5417D1,
0xB9E6FB55C35BCEF7, 0x2DC4734B6FD09931, 0x5E74794FB75BCBE6, 0x993EFFC69D5415D9,
0xE6C9E5169D53E761, 0x9AD35FC69D540AC0, 0x1B3F50ED735BC4B9, 0xC7B3D597B953DC8A,
0x34039BABC75BCEF6, 0x819F20FFC753E643, 0xC8637FC69D5BCEF7, 0x512A8313C753E670,
0x571C94829D541688, 0x086D6C17C15BCEA6, 0x85807731BD53E670, 0x82C046BFC15BC25C,
0xA31E3731BD541929, 0x0D57394FB75BC24E, 0xB28886A69D53E670, 0x044CE5169D540AD3,
0x24B3B933C15BCEF7, 0x287043BDC553E643, 0x92C4734B3555BE92, 0x0AECB4829D5BCEA6,
0xDCAEB0ED7353E641, 0x32FD9BADC553E642, 0x6C73385573540985, 0x64B64ECDC35BC880,
0x3EC7C0A57353E642, 0xEE7B910E9D53E761, 0xEC57F557B953E761, 0x90C47481EA82B469,
0x1C394803B75BC200, 0x6483BF31BB5BC880, 0x0DB50AB9BD53E643, 0x64B69605BD5BC880,
0x1BD8427BC75BC37A, 0x7F742BF9BD541926, 0x627BEFF3B75BD873, 0xF1864EB3B7540D37,
0xB5F07FC69D5417D1, 0xD26B9BBE9D5BC37B, 0x00D713CE9D54162A, 0x4E661B129D53E912,
0x16E1D8329D541678, 0x8F9157B69D541618, 0x746216FA9D5BC1F9, 0xA324136A9D540C52,
0xB9F19FC69D540AD3, 0x6A64A263C15BC298, 0x3466CB59735BC1DB, 0x71740E67B7540C45,
0xC8747F53B9540AD3, 0x1CFDE6BFC15BC200, 0xE2D15FC69D540C45, 0xB7D419F3C153E751,
0xED661B129D540B77, 0xE1CAF34A1AC9AC09, 0x6C90991F7153E643, 0x8B32FBADC556E35B,
0xC0B2A055C556E2F8, 0x71D15FC69D53E761, 0xFBB9FBBE9D53E643, 0x95E965E9C35BC793,
0xBB24136A9D5417CE, 0xEC4953CE9D53E761
```

---

## 5. Message Padding and Block Decomposition

Let $M \in \{0, \dots, 255\}^N$ be the input byte sequence of length $N$ bytes ($\ell = 8N$ bits). Let $B_b = B / 8$, $P_b = P / 8$, and $L_b = L / 8$ denote the block size, pad target, and length-field size in bytes:

- For $w = 32$: $B_b = 96$, $P_b = 88$, $L_b = 8$.
- For $w = 64$: $B_b = 192$, $P_b = 176$, $L_b = 16$.

Padding constructs a byte sequence $P_{\text{pad}}$ of length $T = t \cdot B_b$ bytes as follows:

1. **Delimiter Bits:** Append the 3-bit marker `110` followed by five `0` bits to reach the next byte boundary. For any byte-aligned input, this is the single byte `0xC0` (`11000000` in binary).
2. **Zero Padding:** Compute the number of zero bytes $z \ge 0$ required so that $(N + 1 + z) \equiv P_b \pmod{B_b}$:

$$r = (N + 1) \bmod B_b, \qquad z = \begin{cases} P_b - r & \text{if } r \le P_b \\ B_b + P_b - r & \text{if } r > P_b \end{cases}$$

Append $z$ zero bytes ($0\text{x}00^z$).

3. **Keyed Length Field:** Compute the 64-bit unsigned length value:

$$\lambda = (\text{GodKey}_w + 8N) \bmod 2^{64}$$

Form the $L_b$-byte length suffix:

$$\Lambda = \begin{cases} \operatorname{BE}_{64}(\lambda) & \text{if } w = 32 \quad (8 \text{ bytes}) \\ 0\text{x}00^8 \parallel \operatorname{BE}_{64}(\lambda) & \text{if } w = 64 \quad (16 \text{ bytes}) \end{cases}$$

4. **Padded Message:**

$$P_{\text{pad}} = M \parallel 0\text{xC0} \parallel 0\text{x}00^z \parallel \Lambda$$

The total byte length is $T = N + 1 + z + L_b = t \cdot B_b$, giving $t = T / B_b \ge 1$ blocks.

5. **Word Parsing:** For each block $x \in \{0, \dots, t - 1\}$ and word index $k \in \{0, \dots, 23\}$:

$$M^{(x)}_k = \operatorname{LoadBE}_w\!\left(P_{\text{pad}},\; x \cdot B_b + k \cdot \frac{w}{8}\right)$$

---

## 6. Compression Function

Initialize state $E = E^{(0)}$ and mixing array $A = A^{(0)}$. For each block $x = 0, 1, \dots, t - 1$, apply the two stages below in sequence. Both $E$ and $A$ persist across blocks.

### 6.1 Stage 1: Block Absorption and Cyclic Mixing

First, add the incoming block words component-wise into a temporary vector $V = (V_0, \dots, V_{23}) \in (\mathbb{Z}_{2^w})^{24}$:

$$V_i = \left(M^{(x)}_i + A^{(x)}_i\right) \bmod 2^w, \qquad i = 0, 1, \dots, 23$$

Next, perform 24 sequential cyclic additions for $i = 0, 1, \dots, 23$ (in ascending order of $i$, where updates to $V$ immediately feed subsequent iterations):

$$V_{(i+2) \bmod 24} \leftarrow \left(V_{(i+2) \bmod 24} + V_i + V_{(i+1) \bmod 24}\right) \bmod 2^w$$

$$A^{(x+1)}_{(i+23) \bmod 24} \leftarrow V_{(i+2) \bmod 24}$$

Because each step is an elementary modular addition on $V$ followed by a cyclic index shift by 3 ($A^{(x+1)}_k = V^{\text{final}}_{(k+3) \bmod 24}$), Stage 1 defines an invertible linear map $L: (\mathbb{Z}_{2^w})^{24} \to (\mathbb{Z}_{2^w})^{24}$:

$$A^{(x+1)} = L\!\left(A^{(x)} + M^{(x)}\right)$$

### 6.2 Stage 2: 38-Round ARX Compression

Using the updated mixing array $A = A^{(x+1)}$ and round constants $K_0, \dots, K_{113}$, execute 38 rounds for $i = 0, 1, \dots, 37$.

In round $i$, compute the three lane terms modulo $2^w$:

$$t_1 = e_1 + \left(A_{i \bmod 24} \oplus K_i\right) + \operatorname{ROTL}_w(e_5, 9) \pmod{2^w}$$

$$t_2 = e_6 + \left(A_{(i+8) \bmod 24} \oplus K_{i+38}\right) + \operatorname{ROTL}_w(e_2, 8) \pmod{2^w}$$

$$t_3 = e_9 + \left(A_{(i+16) \bmod 24} \oplus K_{i+76}\right) + \operatorname{ROTL}_w(e_8, 7) \pmod{2^w}$$

Then update the 12-word state $(e_1, \dots, e_{12}) \mapsto (e'_1, \dots, e'_{12})$ according to the exact sequential shift transition:

$$\begin{aligned}
e'_1 &= e_2, & e'_2 &= e_3, & e'_3 &= e_4, & e'_4 &= (e_5 + t_1) \bmod 2^w \\
e'_5 &= e_6, & e'_6 &= e_7, & e'_7 &= e_8, & e'_8 &= (e_9 + t_2) \bmod 2^w \\
e'_9 &= e_{10}, & e'_{10} &= e_{11}, & e'_{11} &= e_{12}, & e'_{12} &= (e_2 + t_3) \bmod 2^w
\end{aligned}$$

**Implementation Note:** In imperative code written as:

```text
e1 = e2;  e2 = e3;   e3 = e4;   e4  = e5 + t1;
e5 = e6;  e6 = e7;   e7 = e8;   e8  = e9 + t2;
e9 = e10; e10 = e11; e11 = e12; e12 = e1 + t3;
```

the variable `e1` on the third line holds the value assigned on the first line (`old e2`). Therefore $e'_{12} = (e_2 + t_3) \bmod 2^w$, matching the closed-form equation above.

---

## 7. Output Extraction

After block $t - 1$ finishes, let $(e_1, \dots, e_{12})$ denote the final state. Each variant computes its output word tuple (all sums modulo $2^w$) and serializes it in big-endian hexadecimal:

$$\begin{aligned}
\text{SPB128}(M) &= (e_1 + e_2 + e_3) \parallel (e_4 + e_5 + e_6) \parallel (e_7 + e_8 + e_9) \parallel (e_{10} + e_{11} + e_{12}) \\
\text{SPB192}(M) &= (e_1 + e_2) \parallel (e_3 + e_4) \parallel (e_5 + e_6) \parallel (e_7 + e_8) \parallel (e_9 + e_{10}) \parallel (e_{11} + e_{12}) \\
\text{SPB256}(M) &= (e_1 + e_{12}) \parallel (e_2 + e_{11}) \parallel (e_3 + e_{10}) \parallel (e_4 + e_9) \parallel e_5 \parallel e_6 \parallel e_7 \parallel e_8 \\
\text{SPB288}(M) &= e_1 \parallel e_2 \parallel e_3 \parallel e_4 \parallel (e_5 + e_7) \parallel (e_{10} + e_8) \parallel (e_6 + e_9) \parallel (e_9 + e_{11}) \parallel (e_{10} + e_{12}) \\
\text{SPB384}(M) &= (e_{12} + e_6) \parallel (e_{11} + e_5) \parallel (e_{10} + e_4) \parallel (e_9 + e_3) \parallel (e_8 + e_2) \parallel (e_7 + e_1) \\
\text{SPB512}(M) &= e_{12} \parallel e_{11} \parallel e_{10} \parallel e_9 \parallel (e_2 + e_7) \parallel (e_3 + e_8) \parallel (e_4 + e_6) \parallel (e_5 + e_1)
\end{aligned}$$

Let $H_{512}(X) \in \{0, \dots, 255\}^{64}$ denote the raw 64-byte big-endian output of `SPB512` over an arbitrary byte string $X$.

---

## 8. SPB1 Authenticated Symmetric Encoding

`SPBEncoding` and `SPBDecoding` implement an Encrypt-then-MAC stream construction using $H_{512}$ as the underlying PRF/hash primitive.

### 8.1 Binary Wire Format

An encoded payload for an $N$-byte plaintext $P$ has total length $N + 53$ bytes:

```text
+-----------------+-------------+----------------+-------------------+-----------------+
| Magic (4 bytes) | Ver (1 byte)| Nonce (16 B)   | Ciphertext (N B)  | MAC Tag (32 B)  |
+-----------------+-------------+----------------+-------------------+-----------------+
| 53 50 42 31     | 01          | R[0 .. 15]     | C[0 .. N-1]       | T[0 .. 31]      |
+-----------------+-------------+----------------+-------------------+-----------------+
```

- `Magic`: ASCII `"SPB1"` (`0x53 0x50 0x42 0x31`).
- `Ver`: format version byte `0x01`.
- `Nonce` ($R$): 16 random bytes generated per encryption via an OS CSPRNG.
- `Header`: the 21-byte prefix $\text{Hdr} = \text{Magic} \parallel \text{Ver} \parallel R$.
- Text encoding (`EncodeText` / `DecodeText`) serializes the $(N + 53)$-byte payload as $2(N + 53)$ uppercase hexadecimal characters.

### 8.2 Domain-Separated Subkey Derivation

Given a non-empty UTF-8 key $K$ and 16-byte nonce $R$, derive two independent 64-byte subkeys using 12-byte ASCII domain labels:

$$K_{\text{enc}} = H_{512}(\text{"SPB-ENC-KEY:"} \parallel K \parallel R)$$

$$K_{\text{mac}} = H_{512}(\text{"SPB-MAC-KEY:"} \parallel K \parallel R)$$

### 8.3 CTR Keystream Encryption

For block counter $c = 0, 1, \dots, \lceil N / 64 \rceil - 1$, compute the 64-byte keystream block:

$$S_c = H_{512}\!\left(K_{\text{enc}} \parallel R \parallel \operatorname{BE}_{64}(c)\right)$$

Each ciphertext byte $C[i]$ for $0 \le i < N$ is computed as:

$$C[i] = P[i] \oplus S_{\lfloor i / 64 \rfloor}[i \bmod 64]$$

### 8.4 Streaming Chunked Chained MAC

Partition ciphertext $C$ into $m = \lceil N / 65536 \rceil$ sequential chunks $C_0, C_1, \dots, C_{m-1}$, where $|C_j| = 65536$ bytes for $0 \le j < m - 1$ and $1 \le |C_{m-1}| \le 65536$ (for $N = 0$, $m = 0$ and the loop executes zero times).

$$\mu_0 = H_{512}(K_{\text{mac}} \parallel \text{Hdr})$$

$$\mu_{j+1} = H_{512}\!\left(\mu_j \parallel K_{\text{mac}} \parallel \operatorname{BE}_{64}(j) \parallel C_j\right), \qquad j = 0, 1, \dots, m - 1$$

$$\mu_{\text{final}} = H_{512}\!\left(\mu_m \parallel K_{\text{mac}} \parallel \operatorname{BE}_{64}(N)\right)$$

$$T = \mu_{\text{final}}[0 \dots 31] \quad (\text{first 32 bytes})$$

### 8.5 Decryption and Verification Rules

A compliant decoder MUST:
1. Verify payload length $\ge 53$ bytes, `Magic == "SPB1"`, and `Ver == 0x01`.
2. Recompute $T'$ over `Hdr` and `C` and compare $T'$ with $T$ in **constant time** ($\bigvee_{i=0}^{31} (T'[i] \oplus T[i]) = 0$).
3. Reject the input without returning plaintext or creating an output file if verification fails.
4. Only after tag verification succeeds, apply the identical CTR keystream XOR to recover $P$.

---

## 9. Official Test Vectors

All test vectors below are verified bit-for-bit across the C#, C++, and SQL Server CLR implementations.

### 9.1 Empty Input (`""`, 0 bytes)

```text
SPB128: 4E9EDD27740067BDF1EF181703156DD8
SPB192: F316B6CFED252E10E263600502737E4552E218339FAEEF77
SPB256: DE7D8299B44823ADBEEEA4B98118A18A420335A6A0602A5F48B32377B9C05ACE
SPB288: 34CADC3FBE4BDA905B882658919D07B88AB6591D1D26D92F8FDBC431E577E2EF0D1924BB
SPB384: 9FE89FE62B8C89B44D7648E3707A62DEB1F1EBB82EA1FF9CA35B7B69DBF0B31C9951D77F72C1B49ABD119E0A6A5061C0
SPB512: A57311D0C135A04765D72AD8F3289CA4525B0ABC8563E647FC65D4CE63B46291FD179B794B0C453B3577167542E3944B5A0C6F11139502C2B269884144B05399
```

### 9.2 ASCII `"abc"` (3 bytes: `61 62 63`)

```text
SPB128: 3F066A15E27317C491B74D095A1D872E
SPB192: 4734732F2F2AB4C9AB1A59E1910B747B53E5A99106E3B62B
SPB256: CED9E56B7F3E43EF4B0BC7E9380496718A14E0652105797CC0B401E2D0577299
SPB288: 745E5710D2D61C1FF7D1F6E63758BDE34AC8E2472391439C21B1520AAD14005EADB55F5E
SPB384: 6D049D3E1ADEC49657BD4F21B1C569F865D37B4D85217FEB796B2B7E7DF87BC743A5CA87C84616420EB4428CC7888A6D
SPB512: A9D3A66069BB798D58CC8B6B6D1A9A9BFA26288D333A8C694848BDEA7E6CA07872EF10BC2C7B51FA1CCF5BD6F42CF0052EDE499E030A3E8BF2AED1CBB35D095C
```

### 9.3 ASCII `"hello"` (5 bytes: `68 65 6C 6C 6F`)

```text
SPB128: DAE83ADB0635CA3BBD905133EAAE6B32
SPB192: D2BC38372E480CE0E019BFFFDDDB70F8D3B37D44F6AFCE29
SPB256: CE9F619FFACCA4C1FC2A9FAD05D0EA77F75D39BDE8BC86428BE5BE7651F5B282
SPB288: 1C3BC6DDB680715A082C02A4261C0A3C8342F83345F44F8BC871667D240113A2A66237CB
SPB384: 8B25F31180BBA90DD74D22207570E413DA76DAEA8B3C6DB2E7711E84F0E4A5FAFA4169214E88A9E8159F2F211CAB822E
SPB512: 5FF784027527838AC2E2BC338589A55DBDD8DE479E626FE6EBD99A0F630AAB075E504335FA18F9282ACBA9D0AD8C0C5A47CC6BB1F86E234F96C6959E4150603D
```

### 9.4 UTF-8 `"سلام"` (8 bytes: `D8 B3 D9 84 D8 A7 D9 85`)

```text
SPB128: 53E8B68E6D183E054E616A71020C84C5
SPB192: 1D25F5567042FE6E339800CF808F5799A102A9F92EDBEDA4
SPB256: E2941DA3696DC55709F358590752500E36053F97FD92C1384C6974783425E321
SPB288: 31047FDAEC21757C36C2C13839803D36826EB40F07567A42CB64D4104B1E62B384C034EA
SPB384: 3C65700889169661B7A066C5B0EB51C3EAB684D806DFD82ED036F11E2D394E6DF4C331B0BD3971593B29530D9A38344A
SPB512: FCBE7D447EBD95F1DAE2AFECDF6E83037D426DFB5FBCE6356CB02FBBBDD3F25148BC351D527DE9FEEC477D3AE8816E30AD1B09A0B17BF2693B2D4AA15D547851
```

### 9.5 Multi-Block Input: 200 Repetitions of `'a'` (200 bytes)

Exercises 3 blocks in the 32-bit subfamily ($200 + 1 + 79 + 8 = 288 = 3 \times 96$ bytes) and 2 blocks in the 64-bit subfamily ($200 + 1 + 167 + 16 = 384 = 2 \times 192$ bytes):

```text
SPB128: F81409E54D6DD33C5DC683456D910D22
SPB192: 23065EAA38A2FCA4E9D881D3DF7472AA6EFC39127CE6E4AB
SPB256: ECC68591B326BDC4C5B7D3B2E1E76204E6AF3E1D032943B6E57CFEF9F9F773B1
SPB288: 3A5EBC34E8A7A276D50DAB3B63955169CC2C3D16EAA19C28817B545148D12BE9A311F1D4
SPB384: 6EB90D594FA27E2DF39B467BED59E44CFD2EB6737EBA7CC9DBD13A7DC1DA0469B98EDA190EEB7EB8FB416632233EC5FE
SPB512: 9F8382FB08673C16EBE8A9CFC6D1915D7A9294BF5D9E649B67E6B939CEE3BBEB58C096B53C9C424E59C4BA50697F628C51D1AC1268575A457DE80D35A58D3B49
```

### 9.6 `SPB1` Authenticated Decoding Vector

Given key `"test-key"`, any compliant `SPB1` decoder MUST verify the authentication tag and decode the following 58-byte payload to `"hello"`:

```text
Hex:      5350423101F22EC2F4DE27C13304BF98DC7018E65979A56BE3B06FBB4796CC1F1116B1984CE418113570427BC28CA94129EBFE616E0972E56371
MagicVer: 5350423101
Nonce:    F22EC2F4DE27C13304BF98DC7018E659
Cipher:   79A56BE3B0
Tag:      6FBB4796CC1F1116B1984CE418113570427BC28CA94129EBFE616E0972E56371
```

---

## 10. Empirical Diffusion Measurements

Single-bit avalanche tests were measured across 200 distinct inputs by flipping 1 bit in the final byte of each input and counting differing digest bits (ideal expectation: 50.0%):

| Variant | Output Bits | Mean Flipped Bits | Mean Percentage | Min / Max Flipped |
| :--- | :---: | :---: | :---: | :---: |
| `SPB128` | 128 | 64.67 | 50.5% | 52 / 78 |
| `SPB192` | 192 | 95.55 | 49.8% | 76 / 110 |
| `SPB256` | 256 | 129.36 | 50.5% | 106 / 149 |
| `SPB288` | 288 | 144.31 | 50.1% | 128 / 164 |
| `SPB384` | 384 | 193.81 | 50.5% | 172 / 218 |
| `SPB512` | 512 | 259.92 | 50.8% | 237 / 289 |

---

## 11. Reference Implementations

All four official implementations conform to this specification and produce identical outputs on all test vectors:

- **C# Library (NuGet `SPBHashing`):** https://github.com/SpCoreProject/SPBHashing
- **C# Console Utility (`SpbAlgorithm`):** https://github.com/SpCoreProject/SpbAlgorithm
- **C++ Implementation (`HashingSPB`):** https://github.com/SpCoreProject/HashingSPB
- **SQL Server CLR (`SPBHashing.SqlClr`):** https://github.com/SpCoreProject/SPBHashing.SqlClr

---

## 12. Security Considerations

The SPB hash family and SPB1 encoding format have not yet undergone formal third-party differential, linear, or algebraic cryptanalysis. Implementers and evaluators should note the following structural properties of version `1.0.1`:

1. **Shared Subfamily Initialization Vectors:** Variants within the same word-width subfamily (`SPB128/192/256/288` and `SPB384/512`) share initial state values and round constants, differing only in output word extraction (no domain separation between digest widths).
2. **Auxiliary Array Evolution:** Across consecutive blocks, `Angels` evolves via a linear map over $(\mathbb{Z}_{2^w})^{24}$ without state feedback from $e_1 \dots e_{12}$; non-linear chaining across blocks is provided by executing the 38-round ARX compression loop on $e_1 \dots e_{12}$ per block.
3. **Shift-Register Asymmetry:** In each compression round, $e'_{12}$ adds $e_2$ rather than the discarded $e_1$, while $e_1$ and $e_5$ both feed into $e'_4$.

Until independent cryptanalysis is published, SPB v1.0.1 is intended for research, evaluation, and experimental use rather than replacing standardized, audited primitives (such as SHA-2, SHA-3, BLAKE3, or AES-GCM) in high-assurance production systems.

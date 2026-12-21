"""Generate a 10.0s stereo 48 kHz sci-fi laser scan & lock SFX track for McpRugpullMutation10s.

Synced frame-accurately to video/src/McpRugpullMutation10s.tsx (300 frames @ 30fps).
Zero external dependencies (Python stdlib only).
"""

import math
import os
import random
import struct
import wave

SR = 48000
DURATION = 10.0
N = int(SR * DURATION)

left = [0.0] * N
right = [0.0] * N
rng = random.Random(8785)


def clamp(v: float) -> float:
    return 1.0 if v > 1.0 else (-1.0 if v < -1.0 else v)


def add_st(idx: int, l: float, r: float) -> None:
    if 0 <= idx < N:
        left[idx] += l
        right[idx] += r


def add_tone(start_s: float, dur_s: float, f0: float, f1: float, amp: float, pan: float = 0.0, attack: float = 0.008, decay: float = 3.5) -> None:
    s0 = int(start_s * SR)
    length = int(dur_s * SR)
    phase = 0.0
    gl = amp * math.sqrt(0.5 * (1.0 - pan))
    gr = amp * math.sqrt(0.5 * (1.0 + pan))
    for i in range(length):
        t = i / max(length, 1)
        freq = f0 + (f1 - f0) * t
        phase += 2.0 * math.pi * freq / SR
        env = (i / SR) / max(attack, 1e-5) if (i / SR) < attack else math.exp(-decay * t)
        v = math.sin(phase) * env
        add_st(s0 + i, v * gl, v * gr)


def add_laser_sweep(start_s: float, dur_s: float, amp: float) -> None:
    s0 = int(start_s * SR)
    length = int(dur_s * SR)
    phase1 = 0.0
    phase2 = 0.0
    lp = 0.0
    for i in range(length):
        t = i / max(length, 1)
        env = math.sin(math.pi * t) ** 0.7
        # Sweeping sci-fi harmonic beam from left (-0.85) to right (+0.85)
        f = 420.0 + 780.0 * math.sin(math.pi * t)
        phase1 += 2.0 * math.pi * f / SR
        phase2 += 2.0 * math.pi * (f * 2.01) / SR
        noise = rng.uniform(-1.0, 1.0)
        lp += 0.08 * (noise - lp)
        sig = (math.sin(phase1) * 0.55 + math.sin(phase2) * 0.25 + lp * 0.35) * env * amp
        pan = -0.85 + 1.7 * t
        add_st(s0 + i, sig * math.sqrt(0.5 * (1.0 - pan)), sig * math.sqrt(0.5 * (1.0 + pan)))


# 1. Deep sci-fi ambient drone (C# minor / tense cyber bed)
for i in range(N):
    t = i / SR
    master = 1.0
    if t < 0.25:
        master = t / 0.25
    elif t > 9.35:
        master = max(0.0, (10.0 - t) / 0.65)
    # Tension ramps up after Day 14 mutation (2.8s)
    tension = 1.0 if t < 2.8 else 1.25
    d1 = math.sin(2.0 * math.pi * 69.30 * t) * 0.085 * tension
    d2 = math.sin(2.0 * math.pi * 103.83 * t) * 0.055 * (0.8 + 0.2 * math.sin(2.0 * math.pi * 0.3 * t))
    d3 = math.sin(2.0 * math.pi * 207.65 * t) * 0.025
    add_st(i, (d1 + d2 * 0.8 + d3 * 0.4) * master, (d1 + d2 * 1.1 + d3 * 0.8) * master)

# 2. Intro boot pulse (0.0s)
add_tone(0.0, 0.7, 138.6, 55.0, 0.20, attack=0.01, decay=3.2)

# 3. Fast-forward Day 01 -> Day 14 ticks (frames 56..83 -> 1.87s..2.77s)
for k in range(10):
    add_tone(1.87 + k * 0.085, 0.04, 700.0 + k * 75.0, 620.0 + k * 70.0, 0.075, pan=-0.2 + k * 0.04, attack=0.002, decay=8.0)

# 4. Day 14 Glitch Mutation Hit (frame 84 = 2.80s)
add_tone(2.80, 0.55, 190.0, 42.0, 0.30, attack=0.003, decay=4.5)
for g in range(5):
    add_tone(2.82 + g * 0.05, 0.045, 1600.0 - g * 210.0, 900.0, 0.11, pan=rng.uniform(-0.6, 0.6), attack=0.001, decay=9.0)

# 5. Sweeping Laser X-Ray Hash Scan (frames 98..156 -> 3.27s..5.20s)
add_laser_sweep(98 / 30.0, 58 / 30.0, 0.19)

# 6. Tactical Lock-On + [DRIFT DETECTED] Alarm (frame 152 = 5.07s)
add_tone(152 / 30.0, 0.22, 1046.5, 1046.5, 0.18, pan=0.25, attack=0.002, decay=6.5)
add_tone(152 / 30.0 + 0.09, 0.35, 1568.0, 1568.0, 0.16, pan=0.25, attack=0.002, decay=5.5)
add_tone(152 / 30.0, 0.50, 120.0, 48.0, 0.24, pan=0.0, attack=0.004, decay=4.0)

# 7. Scene 3 Diff Blade Slam (frame 186 = 6.20s) + Final Lock Resonance (6.87s)
add_tone(186 / 30.0, 0.85, 145.0, 44.0, 0.28, attack=0.004, decay=3.2)
add_tone(206 / 30.0, 0.65, 554.37, 554.37, 0.10, pan=-0.2, attack=0.006, decay=3.5)
add_tone(206 / 30.0 + 0.04, 0.75, 830.61, 830.61, 0.09, pan=0.2, attack=0.006, decay=3.2)

out_dir = os.path.join(os.path.dirname(__file__), "..", "out")
os.makedirs(out_dir, exist_ok=True)
wav_path = os.path.join(out_dir, "mcp_rugpull_mutation_10s_sfx.wav")

with wave.open(wav_path, "wb") as wf:
    wf.setnchannels(2)
    wf.setsampwidth(2)
    wf.setframerate(SR)
    buf = bytearray(N * 4)
    for i in range(N):
        sl = math.tanh(left[i] * 1.15) * 0.90
        sr = math.tanh(right[i] * 1.15) * 0.90
        struct.pack_into("<hh", buf, i * 4, int(clamp(sl) * 32767), int(clamp(sr) * 32767))
    wf.writeframes(buf)

print(f"Wrote {wav_path} ({os.path.getsize(wav_path)} bytes)")

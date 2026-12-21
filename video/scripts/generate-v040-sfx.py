"""Generate a 14.0s stereo 48 kHz cyber-tech soundtrack & SFX track for CanaryWire v0.4.0 promo.

Zero external dependencies (Python stdlib only: math, random, struct, wave).
Synced frame-accurately to video/src/CanaryWireV040Promo.tsx (420 frames @ 30fps).
"""

import math
import os
import random
import struct
import wave

SR = 48000
DURATION = 14.0
N = int(SR * DURATION)

left = [0.0] * N
right = [0.0] * N
rng = random.Random(4013)


def clamp(v: float) -> float:
    if v > 1.0:
        return 1.0
    if v < -1.0:
        return -1.0
    return v


def add_stereo(idx: int, sample_l: float, sample_r: float) -> None:
    if 0 <= idx < N:
        left[idx] += sample_l
        right[idx] += sample_r


def add_sine_tone(start_s: float, dur_s: float, f0: float, f1: float, amp: float, pan: float = 0.0, attack: float = 0.01, decay_exp: float = 3.0) -> None:
    s0 = int(start_s * SR)
    length = int(dur_s * SR)
    phase = 0.0
    gl = amp * math.sqrt(0.5 * (1.0 - pan))
    gr = amp * math.sqrt(0.5 * (1.0 + pan))
    for i in range(length):
        t = i / length
        freq = f0 + (f1 - f0) * t
        phase += 2.0 * math.pi * freq / SR
        if i / SR < attack:
            env = (i / SR) / max(attack, 1e-5)
        else:
            env = math.exp(-decay_exp * t)
        val = math.sin(phase) * env
        add_stereo(s0 + i, val * gl, val * gr)


def add_whoosh(start_s: float, dur_s: float, amp: float, pan_start: float = -0.6, pan_end: float = 0.6) -> None:
    s0 = int(start_s * SR)
    length = int(dur_s * SR)
    lp1 = 0.0
    lp2 = 0.0
    for i in range(length):
        t = i / length
        env = math.sin(math.pi * t) ** 1.6
        # Sweep cutoff up then down for smooth cyber whoosh
        alpha = 0.02 + 0.14 * math.sin(math.pi * t)
        noise = rng.uniform(-1.0, 1.0)
        lp1 += alpha * (noise - lp1)
        lp2 += alpha * (lp1 - lp2)
        val = lp2 * env * amp
        pan = pan_start + (pan_end - pan_start) * t
        gl = math.sqrt(0.5 * (1.0 - pan))
        gr = math.sqrt(0.5 * (1.0 + pan))
        add_stereo(s0 + i, val * gl, val * gr)


def add_ui_tick(start_s: float, freq: float = 1180.0, amp: float = 0.11, pan: float = 0.0) -> None:
    add_sine_tone(start_s, 0.055, freq, freq * 0.72, amp, pan=pan, attack=0.002, decay_exp=7.0)


# 1. Dark ambient D-minor pad (D2, A2, F3, C4) with gentle breathing
pad_freqs = [
    (73.42, 0.09, -0.15, 0.21),   # D2
    (110.00, 0.065, 0.20, 0.17),  # A2
    (174.61, 0.042, -0.35, 0.29), # F3
    (261.63, 0.024, 0.35, 0.23),  # C4 (subtle 7th shimmer)
]
for i in range(N):
    t = i / SR
    # Smooth master fade-in (0..0.35s) and fade-out (13.2..14.0s)
    master = 1.0
    if t < 0.35:
        master = t / 0.35
    elif t > 13.2:
        master = max(0.0, (14.0 - t) / 0.8)

    pl = 0.0
    pr = 0.0
    for f, a, pan, lfo_f in pad_freqs:
        mod = 0.78 + 0.22 * math.sin(2.0 * math.pi * lfo_f * t)
        sig = (math.sin(2.0 * math.pi * f * t) + 0.18 * math.sin(4.0 * math.pi * f * t)) * a * mod
        pl += sig * math.sqrt(0.5 * (1.0 - pan))
        pr += sig * math.sqrt(0.5 * (1.0 + pan))
    add_stereo(i, pl * master, pr * master)

# 2. Subtle half-time tech pulse (every 0.5s from 0.5s to 12.5s)
t_pulse = 0.5
while t_pulse <= 12.5:
    add_sine_tone(t_pulse, 0.12, 92.0, 44.0, 0.075, pan=0.0, attack=0.003, decay_exp=6.0)
    t_pulse += 0.5

# 3. Scene 1 (0.0s - 2.8s): Intro sub-boom + 3 pill pops (frames 16, 24, 32)
add_sine_tone(0.0, 0.9, 118.0, 42.0, 0.24, pan=0.0, attack=0.01, decay_exp=3.2)
add_whoosh(0.0, 0.55, 0.18, -0.5, 0.5)
add_ui_tick(16 / 30.0, 980.0, 0.11, pan=-0.35)
add_ui_tick(24 / 30.0, 1175.0, 0.11, pan=0.0)
add_ui_tick(32 / 30.0, 1480.0, 0.12, pan=0.35)

# 4. Scene 2 (2.8s - 6.8s): Transition + terminal telemetry ticks + critical ping
add_whoosh(2.68, 0.45, 0.22, -0.7, 0.7)
add_sine_tone(2.80, 0.45, 130.0, 55.0, 0.16, pan=0.0, attack=0.008, decay_exp=4.0)
for idx, dt in enumerate([0.22, 0.42, 0.62, 0.85]):
    add_ui_tick(2.8 + dt, 1020.0 + idx * 90.0, 0.055, pan=0.25)
# Frame 84 + 40 = 124 (4.133s): [NEW CRITICAL] alert ping
add_sine_tone(124 / 30.0, 0.42, 880.0, 860.0, 0.12, pan=0.3, attack=0.004, decay_exp=5.5)
add_sine_tone(124 / 30.0 + 0.06, 0.35, 1320.0, 1290.0, 0.075, pan=0.3, attack=0.004, decay_exp=6.0)

# 5. Scene 3 (6.8s - 11.0s): Transition + GitHub Action YAML lock chime
add_whoosh(6.68, 0.45, 0.22, 0.7, -0.7)
add_sine_tone(6.80, 0.42, 146.8, 62.0, 0.16, pan=0.0, attack=0.008, decay_exp=4.0)
# Frame 204 + 26 = 230 (7.667s): SARIF alert card snaps in
add_sine_tone(230 / 30.0, 0.55, 587.33, 587.33, 0.11, pan=0.25, attack=0.005, decay_exp=4.2)  # D5
add_sine_tone(230 / 30.0 + 0.04, 0.65, 880.00, 880.00, 0.085, pan=0.25, attack=0.005, decay_exp=4.0)  # A5

# 6. Scene 4 (11.0s - 14.0s): Outro resolve chord (D major/open 5th uplift)
add_whoosh(10.85, 0.50, 0.20, -0.6, 0.6)
add_sine_tone(11.0, 1.4, 146.83, 73.42, 0.18, pan=0.0, attack=0.02, decay_exp=2.8)
add_sine_tone(11.05, 2.2, 293.66, 293.66, 0.075, pan=-0.25, attack=0.05, decay_exp=1.8)
add_sine_tone(11.12, 2.2, 440.00, 440.00, 0.065, pan=0.25, attack=0.05, decay_exp=1.8)
add_sine_tone(11.20, 2.0, 587.33, 587.33, 0.05, pan=0.0, attack=0.08, decay_exp=2.0)

# Soft limiter & write 16-bit PCM WAV
out_dir = os.path.join(os.path.dirname(__file__), "..", "out")
os.makedirs(out_dir, exist_ok=True)
wav_path = os.path.join(out_dir, "canarywire_v040_sfx.wav")

with wave.open(wav_path, "wb") as wf:
    wf.setnchannels(2)
    wf.setsampwidth(2)
    wf.setframerate(SR)
    frames = bytearray(N * 4)
    for i in range(N):
        # Gentle tanh saturation to prevent clipping
        sl = math.tanh(left[i] * 1.15) * 0.88
        sr = math.tanh(right[i] * 1.15) * 0.88
        il = int(clamp(sl) * 32767)
        ir = int(clamp(sr) * 32767)
        struct.pack_into("<hh", frames, i * 4, il, ir)
    wf.writeframes(frames)

print(f"Wrote {wav_path} ({os.path.getsize(wav_path)} bytes)")

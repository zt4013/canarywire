#!/usr/bin/env python3
"""
Synthesizes English launch narration (`edge_tts`) and a procedural 75-second
dark-cyber ambient synth + sub-bass pulse bed (`wave` + `ffmpeg`) for the
CanaryWire Remotion launch film.

Writes `src/data/audio-manifest.json` so Remotion safely mounts only the
audio files that exist on disk.
"""
import asyncio
import json
import math
import os
import shutil
import struct
import subprocess
import wave
from pathlib import Path

VIDEO_ROOT = Path(__file__).resolve().parent.parent
AUDIO_DIR = VIDEO_ROOT / "public" / "audio"
MANIFEST_PATH = VIDEO_ROOT / "src" / "data" / "audio-manifest.json"

NARRATION_CLIPS = [
    {
        "id": "vo_01",
        "startFrame": 12,
        "text": (
            "At three fourteen AM, your AI coding agent isn't sleeping. "
            "That free MCP plugin you installed yesterday just read your dot env file."
        ),
    },
    {
        "id": "vo_02",
        "startFrame": 245,
        "text": (
            "And slipped your keys through an ordinary HTTPS call. "
            "Static scanners miss obfuscated payloads, and legacy firewalls never know which AI tool sent it."
        ),
    },
    {
        "id": "vo_03",
        "startFrame": 605,
        "text": (
            "Meet CanaryWire — Little Snitch for AI agents. "
            "Drop any untrusted MCP server or skill into a zero-privilege canary sandbox. "
            "We plant fake secrets, intercept every outbound packet locally, and catch silent exfiltration red-handed."
        ),
    },
    {
        "id": "vo_04",
        "startFrame": 1355,
        "text": (
            "Scan every AI client on your machine in seconds. "
            "Lock tool schemas with RFC 8785 fingerprints, and kill silent rug-pull updates before they execute."
        ),
    },
    {
        "id": "vo_05",
        "startFrame": 1865,
        "text": (
            "One hundred percent local. Zero telemetry. Open-source today. "
            "Try CanaryWire in one command — before your agents leak first."
        ),
    },
]


def synthesize_ambient_bed(mp3_path: Path, duration_sec: float = 75.0) -> bool:
    """Create a 75s dark-cyber ambient synth bed with heartbeat & lockdown pulses."""
    wav_path = mp3_path.with_suffix(".wav")
    sample_rate = 44100
    total_samples = int(duration_sec * sample_rate)

    # Low minor-drone frequencies (D1=36.71Hz, A1=55Hz, D2=73.42Hz, F2=87.31Hz)
    chunk_frames = 4410
    with wave.open(str(wav_path), "wb") as wf:
        wf.setnchannels(2)
        wf.setsampwidth(2)
        wf.setframerate(sample_rate)

        for start in range(0, total_samples, chunk_frames):
            end = min(total_samples, start + chunk_frames)
            buf = bytearray()
            for i in range(start, end):
                t = i / sample_rate
                # Master envelope (fade in 1.2s, fade out 2.0s)
                env = min(1.0, t / 1.2) * min(1.0, max(0.0, (duration_sec - t) / 2.0))

                # Tension shifts by act
                if t < 8.0:
                    # Act 1: 03:14 AM heartbeat (70 BPM)
                    beat_phase = (t * 1.166) % 1.0
                    pulse = math.exp(-beat_phase * 11.0) * 0.42
                    sub = math.sin(2 * math.pi * 55.0 * t) * 0.35 + math.sin(2 * math.pi * 36.71 * t) * 0.25
                    pad = math.sin(2 * math.pi * 110.0 * t) * 0.08
                elif t < 20.0:
                    # Act 2: rising minor dissonance
                    pulse = math.exp(-((t * 1.5) % 1.0) * 9.0) * 0.30
                    sub = math.sin(2 * math.pi * 55.0 * t) * 0.32 + math.sin(2 * math.pi * 73.42 * t) * 0.18
                    pad = math.sin(2 * math.pi * 164.81 * t) * 0.08 + math.sin(2 * math.pi * 174.61 * t) * 0.06
                elif t < 45.0:
                    # Act 3: Canary trap hero drive (120 BPM crisp tech pulse)
                    beat_phase = (t * 2.0) % 1.0
                    pulse = math.exp(-beat_phase * 14.0) * 0.48
                    sub = math.sin(2 * math.pi * 55.0 * t) * 0.36 + math.sin(2 * math.pi * 110.0 * t) * 0.14
                    pad = math.sin(2 * math.pi * 220.0 * t) * 0.07 + math.sin(2 * math.pi * 261.63 * t) * 0.05
                    # Red-handed lockdown ping at t=27.5s
                    if 27.5 <= t <= 28.4:
                        dt = t - 27.5
                        pad += math.sin(2 * math.pi * 880.0 * dt) * math.exp(-dt * 5.0) * 0.30
                elif t < 62.0:
                    # Act 4: Verify lock & diff resolve
                    beat_phase = (t * 2.0) % 1.0
                    pulse = math.exp(-beat_phase * 12.0) * 0.36
                    sub = math.sin(2 * math.pi * 55.0 * t) * 0.34 + math.sin(2 * math.pi * 82.41 * t) * 0.16
                    pad = math.sin(2 * math.pi * 220.0 * t) * 0.09 + math.sin(2 * math.pi * 329.63 * t) * 0.05
                else:
                    # Act 5: Warm obsidian resolve + final glitch blip at t=72s
                    pulse = math.exp(-((t * 1.0) % 1.0) * 8.0) * 0.25
                    sub = math.sin(2 * math.pi * 55.0 * t) * 0.32 + math.sin(2 * math.pi * 110.0 * t) * 0.16
                    pad = math.sin(2 * math.pi * 220.0 * t) * 0.10 + math.sin(2 * math.pi * 277.18 * t) * 0.08
                    if 72.0 <= t <= 72.35:
                        dt = t - 72.0
                        pad += math.sin(2 * math.pi * 1320.0 * dt) * math.exp(-dt * 12.0) * 0.25

                # Gentle stereo shimmer
                shimmer_l = math.sin(2 * math.pi * 0.35 * t) * 0.04
                shimmer_r = -shimmer_l
                val_l = max(-0.92, min(0.92, env * (sub * 0.45 + pulse * 0.35 + pad + shimmer_l)))
                val_r = max(-0.92, min(0.92, env * (sub * 0.45 + pulse * 0.35 + pad + shimmer_r)))
                buf.extend(struct.pack("<hh", int(val_l * 11000), int(val_r * 11000)))
            wf.writeframes(buf)

    ffmpeg_bin = shutil.which("ffmpeg")
    if ffmpeg_bin:
        res = subprocess.run(
            [ffmpeg_bin, "-y", "-i", str(wav_path), "-codec:a", "libmp3lame", "-qscale:a", "4", str(mp3_path)],
            capture_output=True,
            text=True,
        )
        if res.returncode == 0 and mp3_path.exists():
            wav_path.unlink(missing_ok=True)
            return True
    return wav_path.exists()


def synthesize_sapi_fallback(text: str, out_mp3: Path) -> bool:
    """Offline Windows System.Speech (en-US) fallback when edge_tts is blocked."""
    if os.name != "nt":
        return False
    wav_path = out_mp3.with_suffix(".wav")
    ffmpeg_bin = shutil.which("ffmpeg")
    if not ffmpeg_bin:
        return False
    escaped_text = text.replace("'", "''")
    escaped_wav = str(wav_path).replace("'", "''")
    ps_script = (
        "Add-Type -AssemblyName System.Speech; "
        "$s = New-Object System.Speech.Synthesis.SpeechSynthesizer; "
        "$en = $s.GetInstalledVoices() | Where-Object { $_.VoiceInfo.Culture.Name -eq 'en-US' } | Select-Object -First 1; "
        "if ($en) { $s.SelectVoice($en.VoiceInfo.Name) }; "
        "$s.Rate = 1; "
        f"$s.SetOutputToWaveFile('{escaped_wav}'); "
        f"$s.Speak('{escaped_text}'); "
        "$s.Dispose()"
    )
    res = subprocess.run(["powershell", "-NoProfile", "-Command", ps_script], capture_output=True, text=True)
    if res.returncode != 0 or not wav_path.exists():
        return False
    conv = subprocess.run(
        [ffmpeg_bin, "-y", "-i", str(wav_path), "-codec:a", "libmp3lame", "-qscale:a", "3", str(out_mp3)],
        capture_output=True,
        text=True,
    )
    wav_path.unlink(missing_ok=True)
    return conv.returncode == 0 and out_mp3.exists() and out_mp3.stat().st_size > 1000


async def synthesize_voiceover() -> dict:
    manifest = {"ambient": None, "clips": []}
    AUDIO_DIR.mkdir(parents=True, exist_ok=True)
    MANIFEST_PATH.parent.mkdir(parents=True, exist_ok=True)

    ambient_mp3 = AUDIO_DIR / "ambient_bed.mp3"
    if synthesize_ambient_bed(ambient_mp3):
        if ambient_mp3.exists():
            manifest["ambient"] = "audio/ambient_bed.mp3"
        elif ambient_mp3.with_suffix(".wav").exists():
            manifest["ambient"] = "audio/ambient_bed.wav"

    edge_tts = None
    try:
        import edge_tts as _edge_tts  # type: ignore
        edge_tts = _edge_tts
    except Exception:
        pass

    voice = "en-US-AndrewMultilingualNeural"
    for clip in NARRATION_CLIPS:
        out_mp3 = AUDIO_DIR / f"{clip['id']}.mp3"
        ok = False
        if edge_tts is not None:
            try:
                comm = edge_tts.Communicate(clip["text"], voice, rate="-2%", pitch="-2Hz")
                await comm.save(str(out_mp3))
                ok = out_mp3.exists() and out_mp3.stat().st_size > 1000
            except Exception as e:
                print(f"Note: edge_tts blocked for {clip['id']}, using offline SAPI en-US fallback ({e})")
        if not ok:
            ok = synthesize_sapi_fallback(clip["text"], out_mp3)
        if ok:
            manifest["clips"].append(
                {
                    "id": clip["id"],
                    "src": f"audio/{clip['id']}.mp3",
                    "startFrame": clip["startFrame"],
                    "text": clip["text"],
                }
            )
            print(f"Synthesized {out_mp3.name} ({out_mp3.stat().st_size} bytes)")

    MANIFEST_PATH.write_text(json.dumps(manifest, indent=2) + "\n", encoding="utf-8")
    print("Wrote audio manifest:", MANIFEST_PATH)
    return manifest


if __name__ == "__main__":
    asyncio.run(synthesize_voiceover())

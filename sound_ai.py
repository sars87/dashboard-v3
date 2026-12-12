#!/usr/bin/env python3
"""Name the sounds in one loud stretch with YAMNet (521 AudioSet classes).

Reads raw 16 kHz mono 16-bit samples on stdin and prints JSON:
{"top": [[class name, score], ...], "max": {class name: highest score in any window}}

Runs in its own virtualenv (ai-edge-litert + numpy) so the dashboard
itself needs neither. Everything stays on this machine; nothing is saved.
Usage: sound_ai.py yamnet.tflite yamnet_class_map.csv < samples.raw
"""
import csv
import json
import sys

import numpy as np
from ai_edge_litert.interpreter import Interpreter

WIN = 15600   # 0.975 s, YAMNet's input
HOP = 8000    # 0.5 s between windows


def main():
    model, class_map = sys.argv[1], sys.argv[2]
    names = [row["display_name"] for row in csv.DictReader(open(class_map, encoding="utf-8"))]
    pcm = np.frombuffer(sys.stdin.buffer.read(), dtype="<i2").astype(np.float32) / 32768.0
    if len(pcm) < WIN:
        pcm = np.pad(pcm, (0, WIN - len(pcm)))
    starts = list(range(0, len(pcm) - WIN + 1, HOP))
    windows = [pcm[s:s + WIN] for s in starts]
    rms = np.array([float(np.sqrt(np.mean(w * w))) for w in windows])
    # Score only the loud windows: the quiet tail of a stretch says little.
    loud = [i for i, r in enumerate(rms) if r >= rms.max() * 0.3]

    m = Interpreter(model_path=model)
    m.allocate_tensors()
    inp = m.get_input_details()[0]["index"]
    out = m.get_output_details()[0]["index"]
    scores = []
    for i in loud:
        m.set_tensor(inp, windows[i])
        m.invoke()
        scores.append(m.get_tensor(out).reshape(-1)[:len(names)].copy())
    scores = np.array(scores)
    mean = scores.mean(axis=0)
    peak = scores.max(axis=0)
    top = np.argsort(mean)[::-1][:8]
    print(json.dumps({
        "top": [[names[k], round(float(mean[k]), 3)] for k in top],
        "max": {names[k]: round(float(peak[k]), 3) for k in np.argsort(peak)[::-1][:20]},
    }))


if __name__ == "__main__":
    main()

#!/bin/bash
# Run from anywhere on a Metal-capable Mac with Xcode, FFmpeg, Rust and Node.
set -euo pipefail
cd "$(dirname "$0")/../.."
work=$(mktemp -d "${TMPDIR:-/tmp}/keyring-film.XXXXXXXX")
trap 'rm -rf "$work"' EXIT

npx -y -p playwright@1.65.0 -c "node scripts/film/capture.mjs \"$work\""
swiftc -O scripts/film/main.swift -o "$work/film"

# Keep the original soundtrack in the film, on its original timeline.
"$work/film" "$work" | ffmpeg -hide_banner -loglevel error -stats \
  -f rawvideo -pix_fmt bgra -video_size 1920x1080 -framerate 60 -i pipe:0 \
  -i docs/film/walkthrough.mp4 -map 0:v:0 -map 1:a:0 -c:a copy \
  -vf 'scale=out_color_matrix=bt709:out_range=tv,format=yuv420p' \
  -c:v libx264 -preset fast -crf 16 -colorspace bt709 -color_primaries bt709 -color_trc bt709 \
  -movflags +faststart -metadata title="Keyring — A self-hosted console for Azure Key Vault" \
  -metadata comment="Music: Young Trizzy by Arulo (Mixkit #416), edited. https://mixkit.co/license/" \
  "$work/keyring-overview.mp4"
ffmpeg -loglevel error -ss 5.8 -i "$work/keyring-overview.mp4" -frames:v 1 -q:v 2 "$work/overview.jpg"
ffmpeg -loglevel error -ss 5.8 -i "$work/keyring-overview.mp4" -frames:v 1 "$work/cover.png"
ffmpeg -loglevel error -threads 3 -i "$work/keyring-overview.mp4" \
  -map 0:v -map 0:a -c:v libx264 -threads 4 -preset medium -b:v 1430k \
  -pix_fmt yuv420p -c:a copy -movflags +faststart "$work/keyring.mp4"
mv "$work/keyring-overview.mp4" "$work/keyring.mp4" "$work/overview.jpg" "$work/cover.png" docs/film/

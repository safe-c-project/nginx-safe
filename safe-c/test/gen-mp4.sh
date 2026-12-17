#!/bin/bash
# Make the real MP4 test files with ffmpeg into $1 (default safe-c/test/www).
set -euo pipefail
D=${1:-$(dirname "$0")/www}; mkdir -p "$D"; cd "$D"
q="-loglevel error -y"
ffmpeg $q -f lavfi -i testsrc=duration=20:size=320x240:rate=30 -f lavfi -i sine=duration=20 -c:v libx264 -c:a aac -movflags +faststart a.mp4
ffmpeg $q -f lavfi -i testsrc=duration=12:size=160x120:rate=25 -f lavfi -i sine=duration=12:frequency=440 -c:v libx264 -g 50 -c:a aac b-nofaststart.mp4
ffmpeg $q -f lavfi -i sine=duration=30:frequency=330 -c:a aac c-audio.mp4
ffmpeg $q -f lavfi -i testsrc2=duration=15:size=320x240:rate=24 -c:v libx264 -bf 2 -movflags +faststart d-video-bframes.mp4
ffmpeg $q -f lavfi -i testsrc=duration=8:size=160x120:rate=30 -f lavfi -i sine=duration=8 -c:v mpeg4 -c:a aac -movflags +faststart e-mpeg4.mp4
ls -la

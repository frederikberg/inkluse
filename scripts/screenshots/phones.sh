#!/usr/bin/env bash
# Phone screenshots for the docs, side by side, from the walks' artifacts.
#
#   scripts/screenshots/phones.sh <iphone dir> <android dir> [out]
#
# <iphone dir> holds the PNGs of mac.yaml's simulator walk (artifact
# `mac-artifacts`), <android dir> those of the emulator walk of
# android-e2e.yaml (standard profile, API 36). Both walks run on invented
# data. Each picture below names its file and the shots it is made of, left
# to right; every shot gets a thin grey frame, and the result is written as a
# palette PNG into [out] (docs/images by default). Needs ImageMagick 7.

set -euo pipefail

ios=${1:?iphone artifacts directory}
android=${2:?android artifacts directory}
out=${3:-$(dirname "$0")/../../docs/images}

# name | width of one shot | gap | shots (relative to its platform's directory)
pictures=(
  "iphone-setup.png|560|40|ios:fresh-01-server ios:fresh-03-new-key ios:fresh-06-signal"
  "iphone-first-look-import-status.png|560|40|ios:library-05-first-look ios:fresh-07-importing ios:metered-01-waits-for-wifi"
  "iphone-needs-you.png|560|40|ios:breaker-01-needs-you ios:budget-too-short-01-needs-you ios:sign-in-ending-01-status"
  "android-signal-import-status.png|320|24|android:21-signal-first-look android:23-import-running-screen-on android:22-import-media-waits-for-wifi android:28-status-may-be-paused"
)

for picture in "${pictures[@]}"; do
  IFS='|' read -r name width gap shots <<<"$picture"
  framed=()
  for shot in $shots; do
    dir=$ios
    [[ $shot == android:* ]] && dir=$android
    framed+=("(" "$dir/${shot#*:}.png" -resize "${width}x" -bordercolor "#d4d4d4" -border 1 ")")
  done
  magick -background white "${framed[@]}" -splice "${gap}x0" +append -chop "${gap}x0" +repage \
    -colors 256 "PNG8:$out/$name"
  echo "wrote $out/$name"
done

#!/usr/bin/env bash
# Run from the firmware root with a provisioned server; never overwrite a series.
set -eu
images=${1:?Usage: bash run-blocks.sh IMAGE_DIR NEW_OUTPUT_DIR SERIAL_PORT}
out=${2:?}
port=${3:?}
mkdir "$out"
sha256sum "$images/ecdsa.elf" "$images/mldsa.elf" > "$out/images.sha256"
for block in 1 2 3 4 5 6; do
    if ((block % 2)); then alg=ecdsa; profile=lamassu-ecdsa
    else alg=mldsa; profile=lamassu; fi
    ./scripts/est flash --tool stlink --elf "$images/$alg.elf"
    for index in {1..10}; do
        printf -v id '%s-b%02d-t%02d' "$alg" "$block" "$index"
        for attempt in 1 2 3; do
            dir="$out/$id-a$attempt"
            if python3 tools/lamassu_trials.py --profile "$profile" --serial-port "$port" --trials 1 "$dir"; then
                echo "PASS $id $attempt" >> "$out/attempts.txt"
                break
            fi
            echo "FAIL $id $attempt" >> "$out/attempts.txt"
            if ((attempt == 3)); then exit 1; fi
        done
    done
done

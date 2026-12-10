#!/usr/bin/env bash
# Fetch the GPT-2 vocabulary that backs the honeypot's tokenizer.
#
# The honeypot does not run a real model. It runs a real tokenizer, because the
# attacker's own tooling compares token counts and usage numbers against what a
# genuine API reports. A made up vocabulary would show up immediately in a
# response header or a usage block, so we vendor the actual GPT-2 artefacts and
# embed them into the binary.
#
# Recorded checksums for the files this script produces, verified against the
# upstream GPT-2 repository:
#
#   vocab.json  196139668be63f3b5d6574427317ae82f612a97c5d1cdaf36ed2256dbf636783
#   merges.txt  1ce1664773c50f3e0cc8842619a93edc4624525b728b188a9e0be33b7726adc5
#
# Run from the repository root:
#
#   ./tools/fetch_vocab.sh
#
# The two files are committed. This script exists so the provenance is obvious
# and so the artefacts can be re-fetched if they are ever lost.
set -euo pipefail

repo_root="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
data_dir="${repo_root}/internal/tokenizer/data"
base_url="https://huggingface.co/gpt2/resolve/main"

mkdir -p "${data_dir}"

fetch() {
	local name="$1"
	local target="${data_dir}/${name}"
	if [[ -s "${target}" ]]; then
		echo "already present: ${target}"
		return 0
	fi
	echo "downloading ${name}"
	curl -fsSL --retry 3 --retry-delay 2 -o "${target}.tmp" "${base_url}/${name}"
	mv "${target}.tmp" "${target}"
}

fetch vocab.json
fetch merges.txt

(
	cd "${data_dir}"
	sha256sum vocab.json merges.txt >SHA256SUMS
	sha256sum --check --quiet SHA256SUMS
)

echo "checksums written to ${data_dir}/SHA256SUMS"
cat "${data_dir}/SHA256SUMS"

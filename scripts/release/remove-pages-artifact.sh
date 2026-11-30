#!/usr/bin/env bash
# remove-pages-artifact.sh — delete every artifact of the Pages artifact's
# name from the workflow run. Called by the publish job in release.yml
# whenever the job does not succeed: artifacts belong to the run, not the
# attempt, so a failed attempt's artifact would otherwise be a second
# artifact of that name in every re-run, which deploy-pages refuses.
#
# Environment:
#   GH_TOKEN      — token with actions: write (required)
#   REPOSITORY    — owner/name of the repository (required)
#   RUN_ID        — the workflow run's id (required)
#   ARTIFACT_NAME — the Pages artifact's name (required)
set -euo pipefail

: "${GH_TOKEN:?GH_TOKEN must be set}"
: "${REPOSITORY:?REPOSITORY must be set}"
: "${RUN_ID:?RUN_ID must be set}"
: "${ARTIFACT_NAME:?ARTIFACT_NAME must be set}"

listing="repos/${REPOSITORY}/actions/runs/${RUN_ID}/artifacts?name=${ARTIFACT_NAME}&per_page=100"

for id in $(gh api "${listing}" --jq '.artifacts[].id'); do
    gh api --method DELETE "repos/${REPOSITORY}/actions/artifacts/${id}"
    echo "Deleted artifact ${ARTIFACT_NAME} (${id}) from run ${RUN_ID}"
done

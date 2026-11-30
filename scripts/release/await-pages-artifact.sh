#!/usr/bin/env bash
# await-pages-artifact.sh — block until the workflow run lists exactly the
# Pages artifact this job uploaded. Called by the publish job in release.yml
# between upload-pages-artifact and deploy-pages: deploy-pages resolves the
# artifact by name from this same listing, which shows a finalized artifact
# only after a delay, and refuses a name listed more than once.
#
# Environment:
#   GH_TOKEN      — token with actions: read (required)
#   REPOSITORY    — owner/name of the repository (required)
#   RUN_ID        — the workflow run's id (required)
#   ARTIFACT_NAME — the Pages artifact's name (required)
#   ARTIFACT_ID   — the id upload-pages-artifact reported (required)
set -euo pipefail

: "${GH_TOKEN:?GH_TOKEN must be set}"
: "${REPOSITORY:?REPOSITORY must be set}"
: "${RUN_ID:?RUN_ID must be set}"
: "${ARTIFACT_NAME:?ARTIFACT_NAME must be set}"
: "${ARTIFACT_ID:?ARTIFACT_ID must be set}"

listing="repos/${REPOSITORY}/actions/runs/${RUN_ID}/artifacts?name=${ARTIFACT_NAME}&per_page=100"

for i in $(seq 1 60); do
    ids="$(gh api "${listing}" --jq '[.artifacts[] | select(.expired | not) | .id | tostring] | join(" ")')"
    for id in ${ids}; do
        if [ "${id}" != "${ARTIFACT_ID}" ]; then
            echo "ERROR: artifact ${id} is also named ${ARTIFACT_NAME} in run ${RUN_ID};" \
                "deploy-pages refuses more than one" >&2
            exit 1
        fi
    done
    if [ "${ids}" = "${ARTIFACT_ID}" ]; then
        echo "Artifact ${ARTIFACT_NAME} (${ARTIFACT_ID}) is listed"
        exit 0
    fi
    echo "  attempt ${i}: artifact ${ARTIFACT_ID} not listed yet"
    sleep 2
done

echo "ERROR: artifact ${ARTIFACT_NAME} (${ARTIFACT_ID}) not listed after 120s" >&2
exit 1

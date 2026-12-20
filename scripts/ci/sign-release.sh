#!/usr/bin/env bash
# Hands a complete draft release to warren-app's sign-release.yml, which signs
# its macOS and Windows artifacts with WARRENBROWSE's identities (Developer ID
# and notarization, Authenticode through Certum SimplySign), refuses anything
# unsigned, publishes the release and checks the published bytes. Then waits
# for that run's verdict, so this release run fails when the signing does.
#
#   GH_TOKEN=<actions:write on warren-app> bash scripts/ci/sign-release.sh <repo> <tag> <run id>
#
# The signing secrets live in warren-app alone: one repository holds the
# SimplySign seed, and every login of every repository queues on its one
# concurrency group, which cannot span repositories. The run id names the run
# whose jobs logged the checksums of what they built; nothing else is signed.
#
# warren-sdk-ts carries the same script (scripts/ci/sign-release.sh).
set -euo pipefail

repo="${1:?usage: sign-release.sh <repo> <tag> <run id>}"
tag="${2:?usage: sign-release.sh <repo> <tag> <run id>}"
run_id="${3:?usage: sign-release.sh <repo> <tag> <run id>}"
signer=WarrenBrowse/warren-app
title="sign $repo $tag (run $run_id)"
since="$(date -u -d '2 minutes ago' +%Y-%m-%dT%H:%M:%SZ)"

gh workflow run sign-release.yml --repo "$signer" --ref main \
	-f repo="$repo" -f tag="$tag" -f run-id="$run_id"

id=""
for _ in $(seq 1 30); do
	id="$(gh run list --repo "$signer" --workflow sign-release.yml --event workflow_dispatch --limit 30 \
		--json databaseId,displayTitle,createdAt \
		--jq "[.[] | select(.displayTitle == \"$title\" and .createdAt >= \"$since\")] | sort_by(.createdAt) | last | .databaseId // empty")"
	[ -n "$id" ] && break
	sleep 10
done
if [ -z "$id" ]; then
	echo "::error::the signing run of $tag never appeared on $signer"
	exit 1
fi
echo "::notice::signing run https://github.com/$signer/actions/runs/$id"

while :; do
	state="$(gh run view "$id" --repo "$signer" --json status,conclusion --jq '"\(.status) \(.conclusion)"')"
	case "$state" in
	"completed success")
		echo "$tag is signed and published"
		exit 0
		;;
	completed*)
		echo "::error::the signing run ended ${state#completed }: https://github.com/$signer/actions/runs/$id"
		exit 1
		;;
	esac
	sleep 60
done

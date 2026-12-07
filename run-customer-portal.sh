#!/bin/sh
set -eu
cd "$(dirname "$0")"
if [ -z "${SNYK_API_TOKEN_PORTAL:-}" ]; then
  echo "SNYK_API_TOKEN_PORTAL is not set in this environment."
  exit 2
fi
export SNYK_ORG_SLUG=bmm-customerportal
export SNYK_SCAN_BRANCH=dev
export JIRA_PROJECT_KEY=CPL
export JIRA_ISSUE_TYPE=Vulnerability
export SNYK_CREATE_JIRA=1
unset SNYK_REPO || true
node scripts/fetch-snyk-issues.mjs

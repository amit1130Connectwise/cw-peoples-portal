# Customer portal Snyk tickets

This repository is the cloud checkout for the Friday Customer Portal Snyk run. It does not contain the portal source. Snyk already monitors these projects on branch `dev`:

- `cw/peoples-portal/federationgateway`
- `cw/peoples-portal/peoplesportal.client`
- `cw/peoples-portal/peoplesportal.admin.client`
- `cw/peoples-portal/peoplesportal.api`

## Run

The environment secret must be named `SNYK_API_TOKEN_PORTAL`. Do not look for `SNYK_TOKEN`.

```sh
sh run-customer-portal.sh
```

The script calls the Snyk API and asks Snyk to open the Jira issue. Do not call `connectwisedev.atlassian.net` from this machine. Do not clone `gitlab.connectwisedev.com`. Do not change code, upgrade packages, assign tickets, transition tickets, or close tickets.

Post the script report in the run. Include created ticket keys and packages that were skipped because a ticket already exists.

import os
import sys

destination = os.environ.get("PRE_COMMIT_REMOTE_BRANCH", "")
if destination in {"main", "develop", "refs/heads/main", "refs/heads/develop"}:
    sys.exit("Open a pull request for protected branches.")

"""Read-only queries for a Windows host, shared by the lab and the baseline collector.

Every query is one PowerShell pipeline of Get-* cmdlets. PowerShell prints the result as
JSON and exits 1 when it logged an error, so a failed query never reads as an empty result.
Nothing here changes anything on the host.
"""

import json
import subprocess

POWERSHELL = ["powershell", "-NoProfile", "-NonInteractive", "-Command"]
TIMEOUT = 120


class QueryError(Exception):
    """PowerShell did not run, reported an error, or printed something other than the result."""


def script(pipeline):
    """The command for one pipeline: JSON on standard output, exit 1 when PowerShell logged an error.

    Without the exit, PowerShell returns 0 when a cmdlet fails without terminating the session
    and a later cmdlet in the pipeline succeeds. Without -EnumsAsStrings, Windows PowerShell 5.1
    prints enumeration values such as Forwarding or AddressFamily as numbers.
    """
    return "%s | ConvertTo-Json -Compress -Depth 4 -EnumsAsStrings; if ($Error.Count) { exit 1 }" % pipeline


def rows(text):
    """Rows from ConvertTo-Json: nothing for no result, one object for one row, an array for more."""
    text = text.strip()
    if not text:
        return []
    data = json.loads(text)
    return data if isinstance(data, list) else [data]


def query(pipeline):
    """Run one read-only pipeline. Returns its rows, each a dictionary from column name to value."""
    try:
        done = subprocess.run(POWERSHELL + [script(pipeline)], capture_output=True, timeout=TIMEOUT)
    except FileNotFoundError:
        raise QueryError("PowerShell was not found on PATH") from None
    detail = " ".join(done.stderr.decode("utf-8", "replace").split())
    if done.returncode != 0:
        raise QueryError(detail[-400:] or "exit %d" % done.returncode)
    text = done.stdout.decode("utf-8", "replace").strip()
    try:
        return rows(text)
    except ValueError:
        raise QueryError("PowerShell printed %s instead of JSON" % text[:200]) from None

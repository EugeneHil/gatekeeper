"""Tests for the read-only Windows queries. A stand-in for powershell on PATH plays the host."""

import os
import tempfile
import unittest
from contextlib import contextmanager

import winhost

# Prints what the script asks for. A script it does not know prints nothing, as an empty result would.
STAND_IN = r"""#!/bin/sh
for argument in "$@"; do
    case "$argument" in
        *FailingQuery*) echo "FailingQuery : The term is not recognized" >&2; exit 1 ;;
        *NotJson*) echo "progress records are not JSON" ;;
        *SingleRow*) echo '{"LocalAddress":"192.168.137.1","LocalPort":53}' ;;
        *ManyRows*) echo '[{"LocalAddress":"127.0.0.1","LocalPort":5302},{"LocalAddress":"0.0.0.0","LocalPort":8953}]' ;;
        *"Get-NetTCPConnection -State Listen -OwningProcess 4242"*) echo '[{"LocalAddress":"192.168.137.1","LocalPort":53}]' ;;
        *"Get-NetUDPEndpoint -OwningProcess 4242"*) echo '[{"LocalAddress":"192.168.137.1","LocalPort":53}]' ;;
        *"Get-NetUDPEndpoint -OwningProcess 9999"*) echo "Get-NetUDPEndpoint : Access is denied" >&2; exit 1 ;;
    esac
done
"""


@contextmanager
def powershell_on_path():
    """Put the stand-in first on PATH for the duration."""
    with tempfile.TemporaryDirectory() as tmp:
        path = os.path.join(tmp, "powershell")
        with open(path, "w") as target:
            target.write(STAND_IN)
        os.chmod(path, 0o755)
        saved = os.environ["PATH"]
        os.environ["PATH"] = tmp + os.pathsep + saved
        try:
            yield
        finally:
            os.environ["PATH"] = saved


class QueryTests(unittest.TestCase):
    def test_many_rows_come_back_in_order(self):
        with powershell_on_path():
            rows = winhost.query("Get-ManyRows")
        self.assertEqual(rows, [{"LocalAddress": "127.0.0.1", "LocalPort": 5302}, {"LocalAddress": "0.0.0.0", "LocalPort": 8953}])

    def test_one_row_is_a_list_too(self):
        with powershell_on_path():
            rows = winhost.query("Get-SingleRow")
        self.assertEqual(rows, [{"LocalAddress": "192.168.137.1", "LocalPort": 53}])

    def test_no_result_is_an_empty_list(self):
        with powershell_on_path():
            rows = winhost.query("Get-NothingKnown")
        self.assertEqual(rows, [])

    def test_a_query_that_failed_is_an_error_naming_its_message(self):
        with powershell_on_path():
            with self.assertRaisesRegex(winhost.QueryError, "The term is not recognized"):
                winhost.query("Get-FailingQuery")

    def test_output_that_is_not_json_is_an_error(self):
        with powershell_on_path():
            with self.assertRaisesRegex(winhost.QueryError, "instead of JSON"):
                winhost.query("Get-NotJson")

    def test_without_powershell_the_query_says_so(self):
        with tempfile.TemporaryDirectory() as tmp:
            saved = os.environ["PATH"]
            os.environ["PATH"] = tmp
            try:
                with self.assertRaisesRegex(winhost.QueryError, "PowerShell was not found on PATH"):
                    winhost.query("Get-ManyRows")
            finally:
                os.environ["PATH"] = saved


class ScriptTests(unittest.TestCase):
    def test_the_command_prints_json_and_exits_1_when_powershell_logged_an_error(self):
        self.assertEqual(
            winhost.script("Get-NetNat"),
            "Get-NetNat | ConvertTo-Json -Compress -Depth 4; if ($Error.Count) { exit 1 }",
        )


if __name__ == "__main__":
    unittest.main()

"""Tests for the read-only Windows queries. A stand-in for powershell on PATH plays the host."""

import os
import tempfile
import unittest
from contextlib import contextmanager
from typing import NamedTuple

import winhost

# Answers the first rule whose pattern the script contains. A rule is N.pattern with N.out or N.err.
# A script no rule matches prints nothing, as an empty result would.
STAND_IN = r"""#!/bin/sh
for argument do script="$argument"; done
for pattern in "$LAB_STAND_IN_RULES"/*.pattern; do
    [ -f "$pattern" ] || continue
    if printf '%s\n' "$script" | grep -qF -f "$pattern"; then
        if [ -f "$pattern.err" ]; then cat "$pattern.err" >&2; exit 1; fi
        cat "$pattern.out"
        exit 0
    fi
done
exit 0
"""


# pattern: text the script has to contain. out: what is printed. error: what fails the query.
class Answer(NamedTuple):
    pattern: str
    out: str = None
    error: str = None


@contextmanager
def powershell_on_path(answers):
    """Put the stand-in first on PATH for the duration, answering with the given rules in order."""
    with tempfile.TemporaryDirectory() as tmp:
        rules = os.path.join(tmp, "rules")
        os.mkdir(rules)
        for number, answer in enumerate(answers, 1):
            path = os.path.join(rules, "%d.pattern" % number)
            with open(path, "w") as target:
                target.write(answer.pattern)
            with open(path + (".err" if answer.error else ".out"), "w") as target:
                target.write(answer.error or answer.out or "")
        os.mkdir(os.path.join(tmp, "bin"))
        program = os.path.join(tmp, "bin", "powershell")
        with open(program, "w") as target:
            target.write(STAND_IN)
        os.chmod(program, 0o755)
        saved = os.environ["PATH"], os.environ.get("LAB_STAND_IN_RULES")
        os.environ["PATH"] = os.path.join(tmp, "bin") + os.pathsep + saved[0]
        os.environ["LAB_STAND_IN_RULES"] = rules
        try:
            yield
        finally:
            os.environ["PATH"] = saved[0]
            if saved[1] is None:
                del os.environ["LAB_STAND_IN_RULES"]
            else:
                os.environ["LAB_STAND_IN_RULES"] = saved[1]


MANY = '[{"LocalAddress":"127.0.0.1","LocalPort":5302},{"LocalAddress":"0.0.0.0","LocalPort":8953}]'
ONE = '{"LocalAddress":"192.168.137.1","LocalPort":53}'


@unittest.skipIf(os.name == "nt", "platform: the stand-in is a shell script, and Windows has PowerShell")
class QueryTests(unittest.TestCase):
    def test_many_rows_come_back_in_order(self):
        with powershell_on_path([Answer("ManyRows", out=MANY)]):
            rows = winhost.query("Get-ManyRows")
        self.assertEqual(rows, [{"LocalAddress": "127.0.0.1", "LocalPort": 5302}, {"LocalAddress": "0.0.0.0", "LocalPort": 8953}])

    def test_one_row_is_a_list_too(self):
        with powershell_on_path([Answer("SingleRow", out=ONE)]):
            rows = winhost.query("Get-SingleRow")
        self.assertEqual(rows, [{"LocalAddress": "192.168.137.1", "LocalPort": 53}])

    def test_no_result_is_an_empty_list(self):
        with powershell_on_path([Answer("SingleRow", out=ONE)]):
            rows = winhost.query("Get-NothingKnown")
        self.assertEqual(rows, [])

    def test_a_query_that_failed_is_an_error_naming_its_message(self):
        with powershell_on_path([Answer("FailingQuery", error="FailingQuery : The term is not recognized")]):
            with self.assertRaisesRegex(winhost.QueryError, "The term is not recognized"):
                winhost.query("Get-FailingQuery")

    def test_output_that_is_not_json_is_an_error(self):
        with powershell_on_path([Answer("NotJson", out="progress records are not JSON")]):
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
            "Get-NetNat | ConvertTo-Json -Compress -Depth 4 -EnumsAsStrings; if ($Error.Count) { exit 1 }",
        )


if __name__ == "__main__":
    unittest.main()

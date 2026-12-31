"""Exercise two Windows release packages on an isolated loopback lab."""

import argparse
from contextlib import closing, contextmanager
import hashlib
import os
from pathlib import Path
import re
import shutil
import sqlite3
import subprocess
import tempfile
import time
import zipfile

import run
from test_gatekeeper_server import FIRST_POLICY, WIDER_POLICY, service_config, write_json


def unpack(archive, target):
    if not re.fullmatch(r"gatekeeper-v\d+\.\d+\.\d+-windows-amd64\.zip", archive.name):
        raise ValueError(f"Unexpected package name: {archive.name}")
    digest = hashlib.sha256(archive.read_bytes()).hexdigest()
    lines = archive.with_name("SHA256SUMS").read_text(encoding="ascii").splitlines()
    if [line.lower() for line in lines] != [f"{digest}  {archive.name}"]:
        raise ValueError(f"SHA-256 mismatch: {archive}")
    member = archive.with_suffix(".exe").name
    with zipfile.ZipFile(archive) as package:
        if package.namelist().count(member) != 1:
            raise ValueError(f"Expected one {member}")
        target.write_bytes(package.read(member))


@contextmanager
def serve(binary, config):
    log = binary.with_suffix(".stdout")
    with log.open("wb") as output:
        process = subprocess.Popen([binary, "serve", "--config", config], stdout=output)
    try:
        # The lab's initial RPZ already gives the expected answers. Wait for
        # the CLI to finish recovery and its first sample before probing DNS.
        deadline = time.monotonic() + 60
        while b"service running" not in log.read_bytes():
            if process.poll() is not None:
                raise RuntimeError(f"Service exited with {process.returncode}")
            if time.monotonic() >= deadline:
                raise RuntimeError("Service did not announce readiness")
            time.sleep(0.2)
        yield process
    finally:
        process.terminate()
        try:
            process.wait(timeout=20)
        except subprocess.TimeoutExpired:
            process.kill()
            process.wait(timeout=5)


def verify(process, lab, later):
    target = run.Target(lab.host, lab.port)
    cases = (
        ("example.test", "A", False, "NXDOMAIN"),
        ("safe.example.test", "A", False, ("NOERROR", "192.0.2.20")),
        ("later.test", "A", False, later),
    )
    deadline = time.monotonic() + 60
    while time.monotonic() < deadline:
        if process.poll() is not None:
            raise RuntimeError(f"Service exited with {process.returncode}")
        observed, ok = target.batch(cases)
        if ok:
            return
        time.sleep(0.5)
    raise RuntimeError(f"Expected {cases}, received {observed}")


def active_version(database, schema):
    with closing(sqlite3.connect(database)) as store:
        if store.execute("SELECT MAX(version) FROM gatekeeper_schema").fetchone() != (schema,):
            raise RuntimeError(f"Expected schema {schema}")
        if store.execute("PRAGMA integrity_check").fetchall() != [("ok",)] or store.execute("PRAGMA foreign_key_check").fetchall():
            raise RuntimeError("Database integrity check failed")
        (version,), = store.execute("SELECT version FROM policies WHERE active = 1").fetchall()
        return version


def counter_snapshot(database):
    # A read-only connection can leave an empty WAL behind after the last read.
    with closing(sqlite3.connect(database.as_uri() + "?mode=rw", uri=True)) as store:
        rows = store.execute("SELECT policy_version, day, allow, deny, error FROM counters")
        return {(version, day): (allow, deny, error) for version, day, allow, deny, error in rows}


def saved_counters(database, version):
    saved = counter_snapshot(database)
    if not saved:
        print("Previous sampler recorded no rows. Seeding 11 allows, 7 denies and 2 errors.")
        with closing(sqlite3.connect(database)) as store, store:
            store.execute(
                "INSERT INTO counters (policy_version, day, allow, deny, error) VALUES (?, date('now'), 11, 7, 2)",
                (version,),
            )
        saved = counter_snapshot(database)
    print(f"Before upgrade: {saved}")
    return saved


def require_history(saved, current):
    for key, counts in saved.items():
        if key not in current or any(new < old for new, old in zip(current[key], counts)):
            raise RuntimeError(f"Counter history lost for {key}: {saved} -> {current}")


def wait_for_growth(database, saved, version):
    # A run can cross midnight UTC. Count only the active policy's deltas.
    deadline = time.monotonic() + 30
    while True:
        current = counter_snapshot(database)
        require_history(saved, current)
        deltas = [
            tuple(new - old for new, old in zip(counts, saved.get(key, (0, 0, 0))))
            for key, counts in current.items() if key[0] == version
        ]
        if sum(row[0] for row in deltas) >= 2 and sum(row[1] for row in deltas) >= 2:
            return current
        if time.monotonic() >= deadline:
            raise RuntimeError(f"Missing counter growth for policy {version}: {saved} -> {current}")
        time.sleep(0.5)


def require_restored(saved, current):
    if current != saved:
        raise RuntimeError(f"Counter rollback mismatch: expected {saved}, received {current}")


def rehearse(previous, candidate, root):
    backup = root / "backup"
    backup.mkdir()
    binary = root / "gatekeeper.exe"
    upgrade = root / "candidate.exe"
    unpack(previous, binary)
    unpack(candidate, upgrade)
    options = run.parse_args(["local", "--workdir", str(root / "lab")])
    options.sbindir = os.environ.get("UNBOUND_SBIN")
    lab = run.Lab(options)
    try:
        lab.write_files()
        lab.start_upstream()
        lab.start_resolver()
        settings = service_config(lab)
        config = write_json(root / "service.json", settings)
        policy = Path(settings["policySourcePath"])
        database = Path(settings["databasePath"])
        write_json(policy, FIRST_POLICY)
        allowed = ("NOERROR", "192.0.2.40")
        with serve(binary, config) as process:
            verify(process, lab, allowed)
            time.sleep(settings["pollSeconds"] * 2)
        version = active_version(database, 1)
        saved = saved_counters(database, version)
        if any(Path(str(database) + suffix).exists() for suffix in ("-wal", "-journal")):
            raise RuntimeError("Database backup requires a clean SQLite shutdown")
        files = (binary, database, policy)
        for path in files:
            shutil.copyfile(path, backup / path.name)
        shutil.copyfile(upgrade, binary)
        with serve(binary, config) as process:
            if active_version(database, 3) != version:
                raise RuntimeError("Upgrade changed the active policy version")
            migrated = counter_snapshot(database)
            if migrated != saved:
                raise RuntimeError(f"Migration changed counters: {saved} -> {migrated}")
            # Each batch includes a denied name and two allowed names.
            verify(process, lab, allowed)
            verify(process, lab, allowed)
            current = wait_for_growth(database, saved, version)
            print(f"After upgrade probes: {current}")
            write_json(policy, WIDER_POLICY)
            verify(process, lab, "NXDOMAIN")
        lab.stop(lab.resolver_conf, lab.control_ok)
        for suffix in ("-wal", "-shm", "-journal"):
            Path(str(database) + suffix).unlink(missing_ok=True)
        for path in files:
            original = backup / path.name
            shutil.copyfile(original, path)
            if path.read_bytes() != original.read_bytes():
                raise RuntimeError(f"Restore mismatch: {path.name}")
        lab.write_files()
        lab.start_resolver()
        with serve(binary, config) as process:
            require_restored(saved, counter_snapshot(database))
            print(f"Restored counters: {saved}")
            verify(process, lab, allowed)
            time.sleep(settings["pollSeconds"] * 2)
        active_version(database, 1)
        after = counter_snapshot(database)
        require_history(saved, after)
        print(f"After rollback probes: {after}")
    finally:
        lab.stop_all()


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("previous", type=Path)
    parser.add_argument("candidate", type=Path)
    args = parser.parse_args()
    with tempfile.TemporaryDirectory() as tmp:
        rehearse(args.previous, args.candidate, Path(tmp))
    print("Upgrade and rollback passed.")

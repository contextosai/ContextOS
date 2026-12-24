"""Load and disaster-recovery drill for Tower on disposable PostgreSQL servers.

Seeds a gateway and a Tower database, runs concurrent reads and assignments through
two Tower replicas, backs both databases up and destroys the server. A second,
empty server then restores the backups, and a new process must find the same signed
chains, findings, case and queued revocation, and keep writing to them.

    python3 examples/platform/drill.py --report drill.json

Needs Docker and a Rust toolchain. It only connects to containers it starts itself.
The numbers describe this machine. Repeat the drill on your own infrastructure
before setting objectives.
"""
import argparse
import hashlib
import json
import os
from pathlib import Path
import secrets
import subprocess
import tempfile
import time

ROOT = Path(__file__).resolve().parents[2]
IMAGE = "postgres:17"
DATABASES = ("gateway", "tower")


def docker(*args, **kwargs):
    return subprocess.run(["docker", *args], check=True, **kwargs)


def output(*args):
    return docker(*args, stdout=subprocess.PIPE, text=True).stdout.strip()


class Server:
    """One loopback-only PostgreSQL container, removed on exit with its data."""

    def __init__(self, phase):
        self.phase, self.password = phase, secrets.token_hex(16)

    def name(self, database):
        return f"ctx_dr_{self.phase}_{database}"

    def __enter__(self):
        # The password reaches the container through the environment, not the arguments.
        env = dict(os.environ, POSTGRES_PASSWORD=self.password)
        self.id = docker("run", "-d", "-p", "127.0.0.1::5432", "-e", "POSTGRES_PASSWORD", IMAGE,
                         env=env, stdout=subprocess.PIPE, text=True).stdout.strip()
        try:
            self.wait()
            for database in DATABASES:
                docker("exec", self.id, "createdb", "-U", "postgres", self.name(database))
            self.port = output("port", self.id, "5432/tcp").splitlines()[0].rsplit(":", 1)[1]
        except BaseException:
            self.__exit__()
            raise
        return self

    def __exit__(self, *_):
        docker("rm", "-f", "-v", self.id, stdout=subprocess.DEVNULL)

    def wait(self):
        # The image's first server, used for initialisation, does not listen on TCP.
        for _ in range(60):
            ready = subprocess.run(["docker", "exec", self.id, "pg_isready", "-q", "-h", "127.0.0.1", "-U", "postgres"])
            if ready.returncode == 0:
                return
            time.sleep(1)
        raise RuntimeError("PostgreSQL did not start")

    def url(self, database):
        return f"postgres://postgres:{self.password}@127.0.0.1:{self.port}/{self.name(database)}"

    def backup(self, database, path):
        with path.open("wb") as file:
            docker("exec", self.id, "pg_dump", "-U", "postgres", "-Fc", self.name(database), stdout=file)

    def restore(self, database, path):
        with path.open("rb") as file:
            docker("exec", "-i", self.id, "pg_restore", "-U", "postgres", "--exit-on-error", "--single-transaction",
                   "--no-owner", "-d", self.name(database), stdin=file)


def digest(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


def phase(server, args, evidence):
    env = dict(build_env(), DRILL_PHASE=server.phase, DRILL_EVIDENCE=str(evidence),
               DRILL_GATEWAY=server.url("gateway"), DRILL_TOWER=server.url("tower"),
               DRILL_AGENTS=str(args.agents), DRILL_REQUESTS=str(args.requests),
               DRILL_WORKERS=str(args.workers), DRILL_P95_MS=str(args.p95_ms))
    result = subprocess.run([*cargo(args), "--", "--ignored", "--exact", "platform_acceptance"], cwd=ROOT, env=env,
                            stdout=subprocess.PIPE, text=True)
    # A renamed or filtered-out test must not look like a passing drill.
    if result.returncode or "1 passed" not in result.stdout:
        raise SystemExit(f"{server.phase} phase failed\n{result.stdout[-6000:]}")


def build_env():
    # Optimised, but without the shipped build's link-time optimisation, which takes
    # minutes to link and only makes the measured numbers better.
    return dict(os.environ, CARGO_PROFILE_RELEASE_LTO="off", CARGO_PROFILE_RELEASE_CODEGEN_UNITS="16")


def cargo(args):
    return ["cargo", "test", "-q", "-p", "towerd", "--test", "platform_drill", *(["--release"] if args.release else [])]


def run(args, work):
    subprocess.run([*cargo(args), "--no-run"], cwd=ROOT, env=build_env(), check=True)
    evidence = work / "evidence.json"
    backups = {database: work / f"{database}.dump" for database in DATABASES}
    with Server("seed") as seed:
        phase(seed, args, evidence)
        started = time.monotonic()
        for database, path in backups.items():
            seed.backup(database, path)
        backup_seconds = time.monotonic() - started
    # The first server and its data are gone. Only the backups and evidence remain.
    digests = {database: digest(path) for database, path in backups.items()}
    started = time.monotonic()
    with Server("restore") as target:
        for database, path in backups.items():
            target.restore(database, path)
        restored = time.monotonic() - started
        phase(target, args, evidence)
        recovered = time.monotonic() - started
    saved = json.loads(evidence.read_text())
    return {"result": "passed", "profile": "release" if args.release else "debug", "agents": args.agents,
            "p95_limit_ms": args.p95_ms, "load": saved["load"], "initial_sweep_ms": saved["initial_sweep_ms"],
            "recovery": {"backup_seconds": round(backup_seconds, 1), "restore_seconds": round(restored, 1),
                         "verified_and_writing_seconds": round(recovered, 1), "backup_sha256": digests},
            "evidence": saved["evidence"]}


def arguments(argv=None):
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--agents", type=int, default=2500, help="agents, each with one open finding")
    parser.add_argument("--requests", type=int, default=500, help="one in five is an assignment")
    parser.add_argument("--workers", type=int, default=16, help="concurrent clients")
    parser.add_argument("--p95-ms", type=int, default=2000, help="fail above this 95th percentile")
    parser.add_argument("--release", action="store_true", help="measure an optimised build")
    parser.add_argument("--report", type=Path, help="also write the JSON report here")
    args = parser.parse_args(argv)
    if args.agents <= 25 or args.p95_ms < 1 or not 1 <= args.workers <= args.requests:
        parser.error("use more than 25 agents, a positive limit and no more workers than requests")
    if args.requests > 5 * args.agents:
        parser.error("each assignment needs its own agent: at most five requests per agent")
    return args


if __name__ == "__main__":
    options = arguments()
    with tempfile.TemporaryDirectory() as directory:
        report = json.dumps(run(options, Path(directory)), indent=2)
    if options.report:
        options.report.write_text(report + "\n")
    print(report)

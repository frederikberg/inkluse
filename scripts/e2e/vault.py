"""
A vault from the release image for the end-to-end proof: Postgres and the vault in containers on
this machine, and the test issuer the server's own tests use (server/tests/support/issuer.py), whose
key set the vault fetches and whose tokens every client presents.

    python vault.py --image <image> --out <dir>

starts one, writes `<dir>/vault.json` (its URL and one token file per subject under `<dir>/tokens`)
and serves until standard input closes; the proof imports `Vault` instead.
"""

import argparse
import json
import secrets
import socket
import subprocess
import sys
import time
import urllib.request
from dataclasses import dataclass, field
from pathlib import Path

REPO = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(REPO / "server"))

from tests.support.issuer import TestIssuer  # noqa: E402

# renovate: datasource=docker depName=postgres
POSTGRES_IMAGE = "postgres:18.1-alpine"

# The person whose phones set up and own the archive; operators may create an archive without an
# invite, as the vault's operator does.
OWNER = "owner"


def free_port() -> int:
    """A TCP port on 127.0.0.1 nobody listens on now."""
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        port: int = s.getsockname()[1]
        return port


def docker(*args: str, check: bool = True) -> str:
    """One docker command; its standard output."""
    done = subprocess.run(["docker", *args], capture_output=True, text=True, check=False)
    if check and done.returncode != 0:
        raise RuntimeError(f"docker {' '.join(args[:2])} failed: {done.stderr.strip()}")
    return done.stdout.strip()


@dataclass
class Vault:
    """Postgres, the vault and the issuer, until `stop`."""

    image: str
    out: Path
    url: str = ""
    issuer: TestIssuer | None = None
    containers: list[str] = field(default_factory=list)
    database_url: str = ""
    postgres: str = ""
    container: str = ""

    def start(self) -> None:
        """Starts all three and waits for the vault's health route."""
        self.out.mkdir(parents=True, exist_ok=True)
        tag = secrets.token_hex(4)
        password = secrets.token_hex(16)
        pg_port, port = free_port(), free_port()
        self.postgres = f"inkluse-e2e-pg-{tag}"
        docker(
            "run", "-d", "--rm", "--name", self.postgres,
            "-e", "POSTGRES_USER=vault", "-e", f"POSTGRES_PASSWORD={password}",
            "-e", "POSTGRES_DB=vault", "-p", f"127.0.0.1:{pg_port}:5432", POSTGRES_IMAGE,
        )  # fmt: skip
        self.containers.append(self.postgres)
        deadline = time.monotonic() + 120
        while (
            docker("exec", self.postgres, "pg_isready", "-U", "vault", check=False).find(
                "accepting"
            )
            < 0
        ):
            if time.monotonic() > deadline:
                raise RuntimeError("Postgres did not start")
            time.sleep(1)
        self.database_url = f"postgresql://vault:{password}@127.0.0.1:{pg_port}/vault"
        self.issuer = TestIssuer()
        self.url = f"http://127.0.0.1:{port}"
        environment = {
            **self.issuer.environment(),
            "INKLUSE_VAULT_AUTH_OPERATOR_SUBJECTS": OWNER,
            "INKLUSE_VAULT_VAULT_BASE_URL": self.url,
            "INKLUSE_VAULT_DATABASE_URL": self.database_url,
            "INKLUSE_VAULT_SERVER_HOST": "127.0.0.1",
            "INKLUSE_VAULT_SERVER_PORT": str(port),
        }
        name = self.container = f"inkluse-e2e-vault-{tag}"
        env_args = [a for k, v in environment.items() for a in ("-e", f"{k}={v}")]
        # The host's network, so the vault reaches the issuer and Postgres on 127.0.0.1.
        docker("run", "-d", "--rm", "--name", name, "--network", "host", *env_args, self.image)
        self.containers.append(name)
        deadline = time.monotonic() + 180
        while True:
            try:
                with urllib.request.urlopen(f"{self.url}/api/health", timeout=5) as r:
                    if r.status == 200:
                        break
            except OSError:
                pass
            if time.monotonic() > deadline or not docker("ps", "-q", "-f", f"name={name}"):
                self.save_logs()
                raise RuntimeError("the vault did not become healthy; see vault.log")
            time.sleep(1)

    def token(self, subject: str) -> Path:
        """A file holding a fresh token for `subject`, valid for the proof's length."""
        assert self.issuer is not None
        path = self.out / "tokens" / subject
        path.parent.mkdir(exist_ok=True)
        path.write_text(self.issuer.mint(subject, expires_in=6 * 3600))
        return path

    def sql(self, statement: str) -> str:
        """One statement against the vault's database, as its operator could run it."""
        return docker(
            "exec", "-i", self.postgres, "psql", "-U", "vault", "-d", "vault", "-At", "-c",
            statement,
        )  # fmt: skip

    def last_error(self) -> str:
        """The vault log's last line naming an error, for a check that the vault failed."""
        logs = subprocess.run(
            ["docker", "logs", "--tail", "400", self.container],
            capture_output=True, text=True, check=False,
        )  # fmt: skip
        lines = [x for x in (logs.stdout + logs.stderr).splitlines() if "Error" in x]
        return lines[-1][:400] if lines else ""

    def save_logs(self) -> None:
        """The vault's log into the output folder."""
        if self.container:
            logs = subprocess.run(
                ["docker", "logs", self.container], capture_output=True, text=True, check=False
            )
            (self.out / "vault.log").write_text(logs.stdout + logs.stderr)

    def stop(self) -> None:
        """Saves the vault's log and removes both containers."""
        self.save_logs()
        for name in reversed(self.containers):
            docker("rm", "-f", name, check=False)
        if self.issuer is not None:
            self.issuer.close()


def main() -> int:
    """Starts a vault and serves until standard input closes."""
    parser = argparse.ArgumentParser(
        description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter
    )
    parser.add_argument("--image", required=True)
    parser.add_argument("--out", type=Path, required=True)
    parser.add_argument("--subject", action="append", default=[OWNER])
    args = parser.parse_args()
    vault = Vault(args.image, args.out)
    try:
        vault.start()
        tokens = {s: str(vault.token(s)) for s in args.subject}
        (args.out / "vault.json").write_text(json.dumps({"url": vault.url, "tokens": tokens}))
        print(json.dumps({"url": vault.url, "tokens": tokens}), flush=True)
        sys.stdin.read()
    finally:
        vault.stop()
    return 0


if __name__ == "__main__":
    sys.exit(main())

"""Run two verified TLS 1.3 handshakes on IPv4 loopback."""
import argparse
import json
from pathlib import Path
import socket
import subprocess
import tempfile
import time

GROUPS = ("X25519", "X25519MLKEM768")


def run(*args):
    result = subprocess.run(["openssl", *args], input="", capture_output=True,
                            text=True, timeout=15)
    if result.returncode:
        raise RuntimeError(result.stderr.strip())
    return result.stdout + result.stderr


def handshake(folder, group):
    cert, key = folder / "cert.pem", folder / "key.pem"
    with socket.socket() as sock:
        sock.bind(("127.0.0.1", 0))
        endpoint = "127.0.0.1:" + str(sock.getsockname()[1])
    args = ["openssl", "s_server", "-accept", endpoint, "-cert", cert,
            "-key", key, "-tls1_3", "-groups", group, "-quiet", "-www"]
    with subprocess.Popen(args, stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL,
                          stderr=subprocess.PIPE, text=True) as server:
        try:
            for _ in range(60):
                if server.poll() is not None:
                    raise RuntimeError(server.stderr.read())
                try:
                    return run("s_client", "-connect", endpoint, "-servername", "localhost",
                               "-CAfile", cert, "-verify_hostname", "localhost",
                               "-verify_return_error", "-tls1_3", "-groups", group, "-brief")
                except RuntimeError as exc:
                    if "refused" not in str(exc).lower():
                        raise
                    time.sleep(0.05)
            raise RuntimeError("Local server did not start")
        finally:
            server.terminate()
            try:
                server.wait(timeout=3)
            except subprocess.TimeoutExpired:
                server.kill()


def experiment():
    results = {}
    with tempfile.TemporaryDirectory() as directory:
        folder = Path(directory)
        run("req", "-x509", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:P-256",
            "-noenc", "-days", "1", "-subj", "/CN=localhost", "-addext",
            "subjectAltName=DNS:localhost", "-keyout", folder / "key.pem",
            "-out", folder / "cert.pem")
        for group in GROUPS:
            transcript = handshake(folder, group)
            if not all(item in transcript for item in ("TLSv1.3", "Verification: OK", group)):
                raise RuntimeError("Incomplete handshake evidence for " + group)
            results[group] = transcript
    return results


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--out", type=Path, help="New directory for brief text transcripts")
    args = parser.parse_args()
    results = experiment()
    if args.out:
        args.out.mkdir()
        for name, transcript in results.items():
            (args.out / (name + ".txt")).write_text(transcript, encoding="utf8")
    print(json.dumps({"openssl": run("version").strip(), "transcripts": results}, indent=2))

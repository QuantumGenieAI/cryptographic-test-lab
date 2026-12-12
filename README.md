# QuantumGenie · Cryptographic Test Lab

Reproduce classical and hybrid TLS 1.3 handshakes locally with OpenSSL and compare the evidence.

## Run the experiment

Use Python 3.11+ and OpenSSL 3.5+ with the default provider and hybrid groups enabled. Run on a machine that permits loopback sockets.

    openssl version
    python3 lab.py --out results

The command writes two brief transcripts into a new directory and prints JSON. Omit `--out` for JSON only. No external service or certificate authority is required. The lab binds to 127.0.0.1, checks the temporary self-signed localhost certificate and removes the ephemeral key when the run finishes.

| Variable | Baseline | Hybrid |
|---|---|---|
| TLS | 1.3 | 1.3 |
| Authentication | ECDSA P-256 | ECDSA P-256 |
| Key exchange | X25519 | X25519MLKEM768 |

## Interpret the evidence

Look for the temporary key or negotiated group in each transcript. The hybrid run still authenticates with a classical signature. A matching cipher suite on both runs is expected. Neither transcript establishes production readiness.

Tested on OpenSSL 3.6.4. Check [supported groups](https://docs.openssl.org/3.5/man3/SSL_CONF_cmd/) if either run fails. To analyse both files, clone [pqc-tls-checker](https://github.com/QuantumGenieAI/pqc-tls-checker) alongside this project and run

    python3 ../pqc-tls-checker/check.py results/*.txt

## Contributing

Run `python3 -m unittest -v` from this directory with Python 3.11 or later.
Use synthetic examples and public sources. Never include credentials, customer data or production logs in issues or pull requests.

[QuantumGenie](https://quantumgenie.ai/) · [CipherScan](https://quantumgenie.ai/#cipherscan) · [MIT license](LICENSE)

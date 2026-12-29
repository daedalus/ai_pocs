# ai_pocs

I, Darío Clavijo can only take credit for prompting several LLMs to make this piece of work.

Proof-of-concept scripts and small experiments.

## GHSA-qpc4-4j9q-wc9g

`GHSA-qpc4-4j9q-wc9g.py` is a remote-target PoC for an unauthenticated admin
account creation vulnerability in Cacti. It drives the attack against an
already-running Cacti instance and does not build a container.

### Usage

```bash
pip install requests
python3 GHSA-qpc4-4j9q-wc9g.py --target https://host/cacti
```

### Disclaimer

Use only against systems you own or are authorized to test. Unauthorized access to
computer systems is illegal.

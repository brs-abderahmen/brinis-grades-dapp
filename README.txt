Web3 DApp for student grades management - Blockchain practical exam (12/12/2026)
Abderahmen Brinis - 5th year AI Engineering, English group

Language: Python 3.13 (Flask, requests, cryptography)

Install
    pip install -r requirements.txt

Start the network (5 nodes, one console window per node)
    .\start_network.ps1
or by hand, one terminal per node:
    python setup_keys.py
    python node.py --actor teacher       -> http://localhost:5001   Mr. Karim Haddad (teacher, the only writer)
    python node.py --actor sami          -> http://localhost:5002   Sami Gharbi (student)
    python node.py --actor abderahmen    -> http://localhost:5003   Abderahmen Brinis (student)
    python node.py --actor registrar     -> http://localhost:5004   Ms. Leila Trabelsi (registrar)
    python node.py --actor dean          -> http://localhost:5005   Dr. Hichem Mansouri (dean)
Restart a single node:  .\start_network.ps1 registrar

Cloud deployment on Render (runs all the time, without my PC)
    Repository: https://github.com/brs-abderahmen/brinis-grades-dapp   Blueprint: render.yaml (5 free web services)
    teacher     https://brinis-grades-teacher-br1w.onrender.com
    sami        https://brinis-grades-sami-br1w.onrender.com
    abderahmen  https://brinis-grades-abderahmen-br1w.onrender.com
    registrar   https://brinis-grades-registrar-br1w.onrender.com
    dean        https://brinis-grades-dean-br1w.onrender.com
    Each service runs node.py for one actor. NODE_URL_TEMPLATE gives the address of the other nodes.
    The private keys are committed only encrypted (keys_sealed/, AES-256); KEY_PASSPHRASE is set as a secret
    environment variable on Render and each node decrypts only its own key.
    Free plan: a service sleeps after ~15 min without traffic (first request then takes ~1 min); the nodes
    ping each other every 4 s, which keeps them awake. No persistent disk: a restarted node copies the chain
    back from the others.

Temporary public access from my PC (Cloudflare tunnels)
    .\deploy_online.ps1        (needs cloudflared.exe from Cloudflare; no account needed)
    The public addresses are written to public_urls.txt. The tunnels forward to the nodes running on this
    machine, so the nodes must stay on.

Files
    deploy_online.ps1  one Cloudflare tunnel per node, public URLs in public_urls.txt
    config.py       actors, ports, difficulty (4), who can read what
    blockchain.py    Block, proof of work, validation of a block and of a full chain
    crypto_utils.py  RSA-2048 keys, RSA-PSS signatures, hybrid encryption (AES/Fernet + RSA-OAEP)
    node.py          the node: REST API between nodes + web interface of its actor
    setup_keys.py    creates one key pair per actor (keys/<actor>/private.pem, pki/<actor>.pem)
    start_network.ps1
Created at run time: keys/, pki/, data/<actor>_chain.json (each node's own copy of the chain)

How it works
    - The teacher publishes a grade: the transaction is encrypted, signed with the teacher's private key, put in a
      block, mined (hash must start with 0000) and sent to the 4 other nodes, which verify it before adding it.
    - Each node keeps its own chain on disk and shows only what its actor can decrypt.
    - One grade per (student, course): record_id = SHA-256(student|course) is public, a second grade with the same
      id is refused by the teacher's node and by every other node.
    - Every 4 s each node checks its peers and adopts the longest valid chain (consensus). A restarted node
      reloads its chain from disk, then catches up with the network.

Security
    Confidentiality: grade value encrypted with a random AES key; this key is encrypted only for the teacher,
                     the student concerned and the registrar. (student, course) is also readable by the dean.
    Integrity:       SHA-256 hash chain + PoW + miner signature + teacher signature on every grade; any modified
                     or forged block is refused ("Verify my chain", "Repair from peers", security test buttons).
    Availability:    5 independent nodes, broadcast with short timeouts, offline peers are skipped, longest
                     valid chain resync on restart.
